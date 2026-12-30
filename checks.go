package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	// A release comes every night and a list every day. After this time one was missed.
	staleAfter = 36 * time.Hour

	// At most so many holes may be U that were not U in the last edition, and so
	// many altogether. DESIGN.md says where the numbers come from.
	maxDoubt   = 20
	maxUnclear = 100

	// What ES accepts at most. Packed means the published bytes themselves.
	// ES has the same numbers in internal/lists/own.go, and a test there reads these.
	maxRows     = 1_000_000
	maxListSize = 20 << 20
	maxPacked   = 4 << 20
	maxLine     = 256 << 10 // with its end
)

var (
	errRefused = errors.New("this edition is refused")
	errOld     = errors.New("too old")
	errNothing = errors.New("nothing new")
	errLook    = errors.New("please look at it")
)

// verdict collects what speaks against an edition, each with its rule.
type verdict struct {
	rules, reasons, warns, notes []string
	look                         string // why a person must look at it all the same
}

func (v *verdict) refuse(rule, format string, args ...any) {
	v.rules = append(v.rules, rule)
	v.reasons = append(v.reasons, rule+": "+fmt.Sprintf(format, args...))
}

// err names the rules and how often each one struck, for the run's summary.
func (v *verdict) err() error {
	if v.reasons == nil {
		return nil
	}
	return fmt.Errorf("%w (%s):\n  %s", errRefused, counts(v.rules), strings.Join(v.reasons, "\n  "))
}

// fewer refuses what fell by more than a tenth.
func (v *verdict) fewer(what string, now, last int) {
	if now*10 < last*9 {
		v.refuse("fewer", "%s fell from %d to %d", what, last, now)
	}
}

// doubt takes one word for everything that is newly in doubt.
func (v *verdict) doubt(what string, why []string) {
	if len(why) > maxDoubt {
		v.refuse("doubt", "%d %s, at most %d may be: %s", len(why), what, maxDoubt, counts(why))
	} else if len(why) > 0 {
		v.warns = append(v.warns, fmt.Sprintf("%d %s: %s", len(why), what, counts(why)))
	}
}

// counts says how often each word is there, the commonest first.
func counts(words []string) string {
	n := map[string]int{}
	for _, w := range words {
		n[w]++
	}
	all := slices.SortedFunc(maps.Keys(n), func(a, b string) int { return cmp.Or(n[b]-n[a], cmp.Compare(a, b)) })
	for i, w := range all {
		all[i] = fmt.Sprintf("%s %d", w, n[w])
	}
	return strings.Join(all, ", ")
}

// refuse is for what ends a run at once.
func refuse(rule, format string, args ...any) error {
	v := &verdict{}
	v.refuse(rule, format, args...)
	return v.err()
}

// current says whether an edition of this day belongs to now.
func current(day, now time.Time) error {
	date := day.Format(time.DateOnly)
	if day.After(now) {
		return refuse("day", "%s has not begun yet", date)
	}
	if now.Sub(day) > staleAfter {
		return fmt.Errorf("%w: the newest is of %s, an edition was missed", errOld, date)
	}
	return nil
}

// follows says whether this release file can come after the last edition.
func follows(last *Edition, day time.Time, digest string) error {
	if last == nil {
		return nil
	}
	date, before := day.Format(time.DateOnly), last.Source.Format(time.DateOnly)
	daily := last.kind.malware() || last.kind.docker()
	switch {
	case daily && day.Equal(last.Source):
		return errNothing
	case daily && day.After(last.Source):
		return nil
	case digest == last.Digest && day.Equal(last.Source):
		return errNothing
	case digest == last.Digest:
		return refuse("day", "the release of %s is the same file as that of %s", date, before)
	case !day.After(last.Source):
		return refuse("day", "the release of %s is not newer than the last one of %s", date, before)
	}
	return nil
}

func (r Row) at() time.Time {
	t, _ := time.Parse(time.RFC3339, r.Date)
	return t
}

// then returns what is known of a hole after a release showed r. If it showed
// nothing, lost says why. The memory only moves forward, and only the judgement
// in it can give an answer.
func (r Row) then(shown Row, lost string) Row {
	switch shown.at().Compare(r.at()) {
	case 1:
		return shown
	case 0:
		if r.Why != disagreement {
			r.Why = ""
		}
		return r.join(shown)
	}
	if shown.ID != "" {
		lost = "older"
	}
	return newRow(r.ID, r.Date, r.A, r.B, cmp.Or(r.Why, lost))
}

// remember puts what the last edition knew under what the release shows.
func (e *Edition) remember(last *Edition) {
	if last.Datadog == e.Datadog {
		e.Since = last.Since
	}
	if e.lines = nil; e.kind.malware() {
		e.recall(last)
		return
	}
	if e.kind.docker() {
		e.joinDocker(last)
		return
	}
	rows := e.byID()
	for _, old := range last.Rows {
		state := e.states[old.ID]
		r := old.then(rows[old.ID], map[string]string{"PUBLISHED": "vanished", "REJECTED": "rejected", "": "missing"}[state])
		if state == "REJECTED" {
			r.Code = "R"
		}
		rows[old.ID] = r
	}
	e.Rows = slices.Collect(maps.Values(rows))
	e.sort()
}

// unclear returns the reason of each U that was no U before.
func (e *Edition) unclear(before map[string]Row) (why []string) {
	for _, r := range e.Rows {
		if r.Code == "U" && before[r.ID].Code != "U" {
			why = append(why, cmp.Or(r.Why, "reason not in the list"))
		}
	}
	return why
}

// tally counts the lines of a list. For malware, published are Datadog's names,
// records those of OpenSSF, yes are whole packages, and no are those with named
// versions.
type tally struct{ published, records, judged, yes, no int }

func (t tally) known() int { return t.yes + t.no }

func (e *Edition) tally() tally {
	t := tally{published: -e.Rejected}
	for _, records := range e.Records {
		t.published += records
	}
	for _, r := range e.Rows {
		if r.datadog() {
			t.published++
		} else if r.Code != "R" {
			t.records++
		}
	}
	for _, l := range e.entries() {
		switch {
		case e.kind.dockerVulns():
			_, answer, _ := strings.Cut(l.says, " ")
			if proof, _ := splitDoubt(answer); proof != "" {
				t.yes++
			}
		case e.kind.dockerFP():
			if l.says != "U" {
				t.yes++
			}
		case l.says == "Y" || l.says == whole:
			t.yes++
		case l.says != "U" && l.says != doubtful:
			t.no++
		}
		t.judged++
	}
	return t
}

// sound asks all that a list can answer by itself, with or without evidence.
func (e *Edition) sound(v *verdict) {
	t, list, says := e.tally(), e.list(), map[string][]string{}
	for _, l := range e.entries() {
		says[l.name] = strings.Fields(l.says)
	}
	longest := 0
	for line := range bytes.Lines(list) {
		longest = max(longest, len(line))
	}
	for _, c := range []struct {
		what      string
		size, max int
	}{{"lines", t.judged, e.kind.rowLimit()}, {"bytes in one line", longest, maxLine}, {"bytes", len(list), maxListSize}, {"packed bytes", len(e.pack(list)), maxPacked}} {
		if c.size > c.max {
			v.refuse("size", "%d %s, at most %d are allowed", c.size, c.what, c.max)
		} else if c.size*2 >= c.max {
			v.warns = append(v.warns, fmt.Sprintf("%d %s, half or more of the %d allowed", c.size, c.what, c.max))
		}
	}
	if t.known() < e.kind.known {
		v.refuse("coverage", "%d known answers, a full list has at least %d", t.known(), e.kind.known)
	}
	if u := e.unclear(nil); len(u) > e.kind.unclearLimit() {
		v.refuse("unclear", "%d rows are U, at most %d may be: %s", len(u), e.kind.unclearLimit(), counts(u))
	}
	for _, id := range slices.Sorted(maps.Keys(e.kind.famous)) {
		if want := e.kind.famous[id]; !slices.Contains(says[id], want) {
			v.refuse("famous", "%s must be %s and is %q", id, want, says[id])
		}
	}
	for _, id := range e.kind.trusted {
		if slices.Contains(says[id], whole) {
			v.refuse("famous", "%s is accused as a whole", id)
		}
	}
}

// compare checks an edition and what changed since the last one. For the very
// first edition last is nil.
func compare(last, e *Edition, v *verdict) error {
	if err := follows(last, e.Source, e.Digest); err != nil {
		return err
	}
	e.sound(v)
	if e.kind.docker() {
		e.compareDocker(last, v)
		return v.err()
	}
	if e.Source.Sub(e.Updated) > e.kind.quiet {
		v.refuse("contents", "no record changed after %s", e.Updated.Format(time.DateOnly))
	}
	if last != nil {
		if e.Updated.Before(last.Updated) || e.Updated.Equal(last.Updated) && !e.kind.malware() {
			v.refuse("contents", "the latest change was %s, in the last edition %s", e.Updated.Format(time.DateTime), last.Updated.Format(time.DateTime))
		}
	}
	switch {
	case e.kind.malware():
		e.compareMalware(last, v)
	default:
		e.compareRisk(last, v)
	}
	return v.err()
}

func (e *Edition) compareRisk(last *Edition, v *verdict) {
	years := e.kind.years
	if last != nil {
		years = last.Records
	}
	for _, year := range slices.Sorted(maps.Keys(years)) {
		if e.Records[year] < years[year] {
			v.refuse("records", "%d of the year %s, there were %d", e.Records[year], year, years[year])
		}
	}
	if last == nil {
		return
	}
	rows := e.byID()
	for _, old := range last.Rows {
		r := rows[old.ID]
		must := old.then(r, "")
		must.Code = r.Code // it is right for these answers, or less
		if must != r {
			v.refuse("memory", "%s does not follow from the last edition", old.ID)
		}
	}
	now, before := e.tally(), last.tally()
	v.fewer("published records", now.published, before.published)
	v.fewer("known answers", now.known(), before.known())
	v.fewer("yes answers", now.yes, before.yes)
	v.doubt("holes are newly U", e.unclear(last.byID()))
}
