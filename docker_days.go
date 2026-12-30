package main

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"
)

// Why a part is away: an answer is missing or not whole, or too much changed.
const (
	changed  = "changed"
	notWhole = "away"
	tooVague = "doubt"
	tooFew   = "fewer"
)

// joinDocker makes the rows from what today's archive holds and what the last
// edition knew. Each part is judged by itself. One that is away keeps its rows
// and its date.
func (e *Edition) joinDocker(last *Edition) {
	e.Parts, e.Away = map[string]time.Time{}, map[string]string{}
	for part := range e.trouble {
		e.Away[part] = notWhole
	}
	rows := last.byID()
	if e.kind.dockerFP() {
		e.joinTags(last, rows)
	} else {
		e.joinHoles(last, rows)
	}
	e.Rows = slices.Collect(maps.Values(rows))
	e.sort()
	for _, part := range e.kind.parts() {
		if e.Parts[part] = last.Parts[part]; e.Away[part] == "" {
			e.Parts[part] = e.Source
		}
	}
	e.Covered = map[string]int{}
	for tag := range e.tags() {
		repo, _, _ := strings.Cut(tag, ":")
		e.Covered[repoNamed[repo].app.Name]++
	}
}

// tooMuch holds a part back if more changed since the last edition than its
// limits allow. DESIGN.md has the limits.
func (e *Edition) tooMuch(last *Edition, part string, vague, lost, known int) bool {
	switch {
	case last.Parts[part].IsZero():
		return false
	case vague > maxDoubt:
		e.Away[part] = tooVague
	case lost > 2+known/10:
		e.Away[part] = tooFew
	}
	return e.Away[part] != ""
}

// correct puts the reviewed corrections over the rows of one app, or over all.
func (k *kind) correct(rows map[string]Row, app string) {
	for _, c := range corrections {
		if c.list != k.name || !strings.HasPrefix(c.id, app) {
			continue
		}
		r := rows[c.id]
		answer := r.B
		if k.dockerFP() {
			answer = r.A
			if r.Code == "U" {
				answer = "U"
			}
		}
		if cmp.Or(answer, "absent") != c.expected {
			if r.ID == "" {
				r = Row{ID: c.id, Date: nothing, Code: "U", B: "U"}
				if k.dockerFP() {
					r.A, r.B = unknown, nothing
				}
			}
			r.Why = changed
			rows[c.id] = r
			continue
		}
		r = Row{ID: c.id, Code: "Y", Date: cmp.Or(r.Date, nothing), A: r.A, B: cmp.Or(r.B, nothing)}
		says := &r.B
		if k.dockerFP() {
			says = &r.A
		}
		*says = c.value
		_, u := splitDoubt(c.value)
		switch {
		case k.dockerVulns() && u != "":
			r.Code, r.Why = "U", form
		case c.value == "U":
			r.Code, *says = "U", unknown
		case c.value == nothing && k.dockerFP():
			delete(rows, c.id)
			continue
		case c.value == nothing:
			r.Code, r.Why = "R", byHand
		}
		rows[c.id] = r
	}
}

// joinHoles lets today's rows of each app follow yesterday's.
func (e *Edition) joinHoles(last *Edition, rows map[string]Row) {
	attacked, lost, marked := map[string]bool{}, 0, 0
	for _, r := range e.today[kev] {
		attacked[r.ID] = true
	}
	mark := func(r Row) string {
		_, number, _ := strings.Cut(r.ID, "/")
		if attacked[number] || e.Away[kev] != "" && rows[r.ID].A == "K" {
			return "K"
		}
		return nothing
	}
	for _, r := range last.Rows {
		if r.A == "K" {
			marked++
			if mark(r) != "K" {
				lost++
			}
		}
	}
	e.tooMuch(last, kev, 0, lost, marked)
	yesterday := map[string][]Row{}
	for _, r := range last.Rows {
		app, _, _ := strings.Cut(r.ID, "/")
		yesterday[app] = append(yesterday[app], r)
	}
	all := map[string]Row{}
	for _, app := range dockerApps {
		now := map[string]Row{}
		for _, r := range e.today[app.Name] {
			if r.Why != renumbered || rows[r.ID].ID != "" { // others were never asked about
				now[r.ID] = r
			}
		}
		vague, lost, known := 0, 0, 0
		for _, old := range yesterday[app.Name] {
			if e.kind.corrected(old.ID) && now[old.ID].Why != changed {
				continue
			}
			r, there := now[old.ID]
			if r = old.followed(r, there, old.A == "K" || mark(old) == "K"); r.ID == "" {
				continue
			}
			if now[old.ID].Why == changed {
				r.Why = changed
			}
			now[old.ID] = r
			if old.hasProof() {
				if known++; !r.hasProof() && r.Why != renumbered {
					lost++
				}
			}
		}
		for id, r := range now {
			if r.Code == "U" && rows[id].Code != "U" && (r.Why == changed || !e.kind.corrected(id)) {
				vague++
			}
		}
		if e.Away[app.Name] != "" || e.tooMuch(last, app.Name, vague, lost, known) {
			clear(now)
			for _, old := range yesterday[app.Name] {
				now[old.ID] = old
			}
		}
		for id, r := range now {
			if r.Code == "U" {
				answer, day, _ := strings.Cut(r.B, "@")
				_, old, _ := strings.Cut(rows[id].B, "@")
				r.B = answer + "@" + cmp.Or(earliest(old, day), nothing)
			}
			r.A = mark(r)
			all[id] = r
		}
	}
	clear(rows)
	maps.Copy(rows, all)
}

func splitDoubt(answer string) (string, string) {
	i := strings.LastIndexByte(answer, ' ') + 1
	if strings.HasPrefix(answer[i:], "U") {
		return strings.TrimSuffix(answer[:i], " "), answer[i:]
	}
	return answer, ""
}

func (r Row) hasProof() bool {
	proof, _ := splitDoubt(r.B)
	return (r.Code == "Y" || r.Code == "U") && proof != ""
}

// Carry proof through a loss of detail. Only attacked holes also survive
// an explicit retraction or a narrower, fully readable report.
func (old Row) followed(r Row, there, attacked bool) Row {
	if !there && old.Code == "R" {
		return Row{}
	}
	had := old.hasProof()
	if attacked && had && (!there || r.Code == "R") {
		old.Why = kept
		return old
	}
	if !there {
		u := "U@-"
		if _, d := splitDoubt(old.B); strings.HasPrefix(d, "U!@") {
			u = d
		}
		r = Row{ID: old.ID, Code: "U", Date: old.Date, B: u, Why: gone}
	}
	if had && (attacked || r.Code == "U") && !holds(r.B, old.B) {
		before, _ := splitDoubt(old.B)
		proof, u := splitDoubt(r.B)
		r.B = strings.TrimSpace(joinParts(strings.Fields(before+" "+proof)) + " " + u)
		if attacked {
			r.Why = kept
		}
	}
	return r
}

// joinTags adds today's tags to all that were ever seen on a fingerprint. The
// app that makes too many of them unclear is taken out again, no other one.
func (e *Edition) joinTags(last *Edition, rows map[string]Row) {
	for id, r := range rows {
		if rows[id] = r.settled(); rows[id].ID == "" {
			delete(rows, id)
		}
	}
	for _, app := range dockerApps {
		now, vague := map[string]Row{}, 0
		for _, r := range e.today[app.Name] {
			r.B = joinParts(append(strings.Fields(r.B), strings.Fields(rows[r.ID].B)...))
			if r = r.settled(); r.Code == "U" && rows[r.ID].Code != "U" && !e.kind.corrected(r.ID) {
				vague++
			}
			now[r.ID] = r
		}
		if e.Away[app.Name] == "" && !e.tooMuch(last, app.Name, vague, 0, 0) {
			maps.Copy(rows, now)
		}
	}
	e.kind.correct(rows, "")
}

// settled says what the tags on a fingerprint mean together. Tags that today's
// table does not know any more say nothing. If none is left, there is no row.
func (r Row) settled() Row {
	apps, versions, tags := map[string]bool{}, map[string]bool{}, []string{}
	alias := true
	for tag := range strings.FieldsSeq(r.B) {
		if repo, version := readTag(tag); version != "" {
			apps[repo.app.Name], versions[version] = true, true
			alias = alias && repo.app.AliasPrefix
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return Row{}
	}
	longest := slices.MaxFunc(slices.Sorted(maps.Keys(versions)), func(a, b string) int { return len(a) - len(b) })
	for version := range versions {
		alias = alias && strings.HasPrefix(longest+".", version+".")
	}
	r = Row{ID: r.ID, Code: "U", Date: nothing, A: unknown, B: joinParts(tags)}
	if len(apps) == 1 && (len(versions) == 1 || alias) {
		r.Code, r.A = "Y", slices.Collect(maps.Keys(apps))[0]+" "+longest
	}
	return r
}

// readTag reads a tag as the evidence writes it, with its repository.
func readTag(text string) (repo *dockerRepo, version string) {
	name, tag, _ := strings.Cut(text, ":")
	if repo = repoNamed[name]; repo != nil {
		version = repo.version(tag)
	}
	return repo, version
}

// tags returns all tags whose fingerprints are known.
func (e *Edition) tags() map[string]bool {
	all := map[string]bool{}
	if e != nil && e.kind.dockerFP() {
		for _, r := range e.Rows {
			for tag := range strings.FieldsSeq(r.B) {
				if _, version := readTag(tag); version != "" {
					all[tag] = true
				}
			}
		}
	}
	return all
}

// compareDocker checks by the evidence alone that nothing of the last edition
// was lost, and collects what a person must look at.
func (e *Edition) compareDocker(last *Edition, v *verdict) {
	if last == nil {
		for _, part := range e.kind.parts() {
			if !e.Parts[part].Equal(e.Source) {
				v.refuse("coverage", "the first edition needs every part, and %s is away", part)
			}
		}
		last = &Edition{}
	}
	was, now := last.byID(), e.byID()
	for part, at := range last.Parts {
		if e.Parts[part].Before(at) {
			v.refuse("memory", "%s was good on %s", part, at.Format(time.DateOnly))
		}
	}
	for _, old := range last.Rows {
		r, there := now[old.ID]
		lost := !there && old.Code != "R" || (old.A == "K" || r.A == "K" || r.Code == "U") && old.hasProof() && !holds(r.B, old.B)
		if e.kind.dockerFP() {
			lost = slices.ContainsFunc(strings.Fields(old.settled().B), func(tag string) bool { return !slices.Contains(strings.Fields(r.B), tag) })
		}
		if e.kind.dockerVulns() && old.Code == "U" && r.Code == "U" {
			_, before, _ := strings.Cut(old.B, "@")
			_, day, _ := strings.Cut(r.B, "@")
			if earliest(before, day) != day {
				v.refuse("memory", "%s lost its first publication day", r.ID)
			}
		}
		if lost && !e.kind.corrected(old.ID) {
			v.refuse("memory", "%s does not follow from the last edition", old.ID)
		}
	}
	var look []string
	for _, r := range e.Rows {
		if r.Why == changed || r.Why == kept || r.A == "K" && r.Code == "R" && r.Why != byHand && was[r.ID].Code != "R" {
			look = append(look, r.ID+" ("+r.Why+")")
		}
	}
	if look != nil {
		v.look = "changed corrections or attacked holes needing review: " + strings.Join(look, ", ")
	}
}

// reportDocker prints what is known of each part.
func (e *Edition) reportDocker(out io.Writer) {
	about := map[string]map[string]int{}
	for _, r := range e.Rows {
		app := e.kind.appOf(r.ID, r.A)
		if about[app] == nil {
			about[app] = map[string]int{}
		}
		word := map[string]string{"Y": "known", "U": "unclear"}[r.Code]
		if e.kind.dockerVulns() && r.Code == "U" && r.hasProof() {
			word = "mixed"
		}
		if r.Code == "R" {
			word = r.Why
		} else if r.A == "K" {
			about[app]["attacked"]++
		}
		about[app][word]++
	}
	for _, part := range append(e.kind.parts(), unknown) {
		line := fmt.Sprintf("%-12s %s", part, partDate(e.Parts[part]))
		if part == unknown && about[part] == nil {
			continue
		}
		for _, word := range slices.Sorted(maps.Keys(about[part])) {
			line += fmt.Sprintf(", %s %d", word, about[part][word])
		}
		if e.Covered[part] > 0 {
			line += fmt.Sprintf(", tags covered %d", e.Covered[part])
		}
		if e.Away[part] != "" {
			line += strings.TrimSuffix(", away: "+e.Away[part]+" "+e.trouble[part], " ")
		}
		_, _ = fmt.Fprintln(out, line)
	}
}

// appOf returns the app of a hole's name, or of what is said of a fingerprint.
func (k *kind) appOf(name, says string) string {
	if k.dockerFP() {
		name, _, _ = strings.Cut(says, " ")
	}
	app, _, _ := strings.Cut(name, "/")
	return app
}

// dated tells whether an edition says of every part that it speaks of how old it
// is, and its evidence why a part is not of today.
func (e *Edition) dated(public bool) bool {
	for part, at := range e.Parts {
		if !public && at.Equal(e.Source) != (e.Away[part] == "") {
			return false
		}
	}
	_, all := e.Parts[kev]
	all = all || e.kind.dockerFP()
	for _, l := range e.entries() {
		app := e.kind.appOf(l.name, l.says)
		_, ok := e.Parts[app]
		all = all && (ok || app == "U")
	}
	return all
}

func partDate(at time.Time) string {
	if at.IsZero() {
		return nothing
	}
	return at.Format(time.DateOnly)
}

func (k *kind) validPublished(id, value string, end time.Time) bool {
	if k.dockerFP() {
		return k.validAnswer(id, value)
	}
	answer, day, dated := strings.Cut(value, "@")
	_, u := splitDoubt(answer)
	if dated && day != nothing {
		at, err := time.Parse(time.DateOnly, day)
		if err != nil || at.Year() == 0 || !at.Before(end) {
			return false
		}
	}
	return dated == (u != "") && k.validAnswer(id, answer)
}

// validDocker tells whether a row of evidence says only what a Docker list can say.
func (r Row) validDocker(k *kind, end time.Time) bool {
	if k.dockerFP() {
		good := r.Date == nothing && r.B != "" && (r.Why == "" || r.Why == changed)
		return good && (r.Code == "Y" && r.A != "U" && k.validAnswer(r.ID, r.A) || r.Code == "U" && r.A == unknown)
	}
	good := (r.A == "K" || r.A == nothing) && (r.Date == nothing || publisherDay(r.Date, end) == r.Date)
	_, u := splitDoubt(r.B)
	switch r.Code {
	case "Y":
		return good && u == "" && k.validPublished(r.ID, r.B, end) && (r.Why == changed || r.Why == "" || r.Why == kept)
	case "U":
		return good && u != "" && k.validPublished(r.ID, r.B, end) && (r.Why == changed || slices.Contains(unclearWords, r.Why) || r.Why == kept && r.hasProof())
	}
	return good && r.Code == "R" && r.B == nothing && (r.Why == changed || slices.Contains(outWords, r.Why))
}
