package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Why a hole is not clear, and why one is left out. The first word that applies
// is the one that is written. DESIGN.md has the proof that each of them needs.
const (
	form       = "form"
	openEnded  = "open-ended"
	awaiting   = "awaiting"
	gone       = "gone"
	kept       = "kept"
	testOnly   = "no-finished-version"
	otherEd    = "other-edition"
	onlyWin    = "only-windows"
	notTheApp  = "not-the-app"
	rejected   = "rejected"
	renumbered = "other-number"
	byHand     = "corrected"
	kevAddress = "GET https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
)

var (
	unclearWords = []string{form, openEnded, awaiting, gone}
	outWords     = []string{testOnly, otherEd, onlyWin, notTheApp, rejected, renumbered, byHand}
)

// opinion is what sources say about one hole, or what one record says.
type opinion struct {
	versions, unclear, out []string
	end                    string
	unrepaired             bool
}

// Empty means no upper bound. Only compare ends of actual doubts.
func later(a, b string) string {
	c, _ := order(a, b)
	if c < 0 || c == 0 && b > a {
		return b
	}
	return a
}

func (s *opinion) join(o opinion) {
	s.unrepaired = s.unrepaired || o.unrepaired
	s.versions = append(s.versions, o.versions...)
	if len(o.unclear) > 0 {
		switch {
		case len(s.unclear) == 0:
			s.end = o.end
		case o.end == "" || s.end == "":
			s.end = ""
		default:
			s.end = later(s.end, o.end)
		}
		s.unclear = append(s.unclear, o.unclear...)
	}
	s.out = append(s.out, o.out...)
}

// row settles what all of it means together.
func (s opinion) row(id, date string) Row {
	first := func(order, words []string) string {
		return order[slices.IndexFunc(order, func(w string) bool { return slices.Contains(words, w) })]
	}
	switch {
	case s.unclear != nil:
		u := "U"
		if s.end != "" {
			u += "<" + s.end
		} else if s.unrepaired {
			u = "U!"
		}
		return Row{ID: id, Code: "U", Date: date, B: strings.TrimSpace(joinParts(s.versions) + " " + u), Why: first(unclearWords, s.unclear)}
	case s.versions != nil:
		return Row{ID: id, Code: "Y", Date: date, B: joinParts(s.versions)}
	}
	return Row{ID: id, Code: "R", Date: date, B: nothing, Why: first(outWords, s.out)}
}

// readPart asks for everything that a day must hold of one part. It is the only
// place that knows what is expected and when it is whole. Its rows are the holes
// of an app, the fingerprints with their tags, or the numbers in CISA's catalogue.
func (k *kind) readPart(part string, day time.Time, a asker) ([]Row, error) {
	app := appNamed[part]
	switch {
	case part == kev:
		return a.catalogue()
	case k.dockerFP():
		return a.fingerprints(app)
	}
	var all []finding
	for _, p := range app.OSV {
		found, err := a.osv(app, p)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	for _, name := range append([]string{app.NVDCPE}, app.NVDExtraCPEs...) {
		found, err := a.nvd(app, name, day)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	for _, feed := range app.Makers {
		found, err := a.maker(app, feed)
		if err != nil {
			return nil, err
		}
		all = append(all, found...)
	}
	return together(app, all), nil
}

// finding is one record: the holes it is about, and what it says of them.
type finding struct {
	opinion
	ids, others          []string // its holes, and the other numbers it goes by
	published            string
	date                 string // of its last change, or nothing
	reviewed, unreviewed bool   // by GitHub, and not by Go
}

// together puts all records of an app into one row for each hole. No source
// silences another one, but a report that nobody at Go looked at does not count
// beside an advisory that somebody at GitHub did look at.
func together(app *dockerApp, all []finding) (rows []Row) {
	// A repository notice and OSV can learn the CVE at different times.
	aliases := map[string][]string{}
	for _, f := range all {
		if strings.HasPrefix(f.ids[0], "CVE-") {
			for _, id := range f.others {
				if strings.HasPrefix(id, "GHSA-") {
					aliases[id] = append(aliases[id], f.ids...)
				}
			}
		}
	}
	for i, f := range all {
		if ids := aliases[f.ids[0]]; len(ids) > 0 {
			all[i].ids = slices.Compact(slices.Sorted(slices.Values(ids)))
		}
	}
	days := map[string]string{}
	reviewed, holes, dates := map[string]bool{}, map[string]*opinion{}, map[string]string{}
	for _, f := range all {
		for _, id := range f.ids {
			days[id] = earliest(days[id], f.published)
			reviewed[id] = reviewed[id] || f.reviewed
		}
	}
	for _, f := range all {
		for _, id := range f.ids {
			if f.unreviewed && reviewed[id] {
				continue
			}
			if holes[id] == nil {
				holes[id] = &opinion{}
			}
			holes[id].join(f.opinion)
			dates[id] = max(dates[id], f.date)
		}
	}
	for _, f := range all {
		for _, id := range f.others {
			if holes[id] == nil {
				holes[id] = &opinion{out: []string{renumbered}}
				dates[id] = f.date
			}
		}
	}
	byID := make(map[string]Row, len(holes))
	for id, s := range holes {
		key := app.Name + "/" + id
		byID[key] = s.row(key, dates[id])
	}
	dockerVulns.correct(byID, app.Name+"/")
	for _, r := range byID {
		if r.Code == "U" {
			_, id, _ := strings.Cut(r.ID, "/")
			r.B += "@" + cmp.Or(days[id], nothing)
		}
		rows = append(rows, r)
	}
	return rows
}

// Empty and "-" are both unknown. Only a known earlier day can replace one.
func earliest(a, b string) string {
	if a == "" || a == nothing {
		return b
	}
	if b == "" || b == nothing {
		return a
	}
	return min(a, b)
}

func publication(raw, day string) string {
	date, _, _ := strings.Cut(raw, "T")
	if at, err := time.Parse(time.DateOnly, date); err == nil && at.Year() > 0 && date <= day {
		return date
	}
	return ""
}

// publisherDay takes the day from a publisher's date. The rest differs in form.
func publisherDay(date string, end time.Time) string {
	if at, err := time.Parse(time.DateOnly, date[:min(len(date), 10)]); err == nil && at.Before(end) {
		return at.Format(time.DateOnly)
	}
	return nothing
}

func (a asker) catalogue() (rows []Row, err error) {
	return rows, a.chain(kevAddress, func(ans answer) (string, error) {
		var page struct {
			Count           int
			Vulnerabilities []struct{ CVEID string }
		}
		if err := json.Unmarshal(ans.Body, &page); err != nil || page.Count == 0 || page.Count != len(page.Vulnerabilities) {
			return "", away("CISA's catalogue has %d of %d entries: %v", len(page.Vulnerabilities), page.Count, err)
		}
		seen := map[string]bool{}
		for _, v := range page.Vulnerabilities {
			if seen[v.CVEID] || !recordID.MatchString(v.CVEID) {
				return "", away("CISA's catalogue has %q, or has it twice", v.CVEID)
			}
			seen[v.CVEID] = true
			rows = append(rows, Row{ID: v.CVEID})
		}
		return "", nil
	})
}

func (a asker) osv(app *dockerApp, p osvPkg) (found []finding, err error) {
	type question struct {
		Package osvPkg `json:"package"`
		Token   string `json:"page_token,omitempty"`
	}
	floor, end := p.bounds()
	p.Before = ""
	ask := func(q question) string {
		body, _ := json.Marshal(q)
		return "POST https://api.osv.dev/v1/query " + string(body)
	}
	seen := map[string]bool{}
	err = a.chain(ask(question{Package: p}), func(ans answer) (string, error) {
		var page struct {
			Vulns []struct {
				ID, Modified, Withdrawn, Published string
				Aliases                            []string
				Extra                              struct {
					Review string `json:"review_status"`
					GitHub bool   `json:"github_reviewed"`
				} `json:"database_specific"`
				Affected []osvAffected
			}
			Next string `json:"next_page_token"`
		}
		if err := json.Unmarshal(ans.Body, &page); err != nil || len(page.Vulns) == 0 && page.Next == "" {
			return "", away("OSV says nothing about %s: %v", p.Name, err)
		}
		for _, v := range page.Vulns {
			f := finding{ids: holeNumbers(v.ID, v.Aliases), others: append(v.Aliases, v.ID), published: publication(v.Published, ans.Day), date: publisherDay(v.Modified, dayAfter(ans.Day))}
			about, repaired := false, false
			for _, aff := range v.Affected {
				if aff.Package == p {
					about = true
					repaired = f.affected(app, aff, floor, end) || repaired
				}
			}
			if !about || seen[v.ID] || v.Modified == "" || slices.ContainsFunc(f.ids, func(id string) bool { return !dockerVulns.rowID.MatchString("a/" + id) }) {
				return "", away("OSV's record %q is there twice, is cut or is not about %s", v.ID, p.Name)
			}
			seen[v.ID] = true
			if v.Withdrawn != "" {
				f.opinion = opinion{out: []string{rejected}}
			}
			f.reviewed = v.Withdrawn == "" && v.Extra.GitHub && strings.HasPrefix(v.ID, "GHSA-")
			f.unrepaired = f.reviewed && !repaired && end == ""
			f.unreviewed = v.Extra.Review == "UNREVIEWED"
			found = append(found, f)
		}
		if page.Next == "" {
			return "", nil
		}
		return ask(question{p, page.Next}), nil
	})
	if err == nil && len(found) == 0 {
		err = away("OSV has no record of %s", p.Name)
	}
	return found, err
}

func dayAfter(day string) time.Time {
	at, _ := time.Parse(time.DateOnly, day)
	return at.Add(24 * time.Hour)
}

// holeNumbers returns the numbers under which a record's holes are known.
func holeNumbers(id string, aliases []string) []string {
	all := slices.Sorted(slices.Values(append([]string{id}, aliases...)))
	named := func(prefix string) (some []string) {
		for _, n := range all {
			if strings.HasPrefix(n, prefix) {
				some = append(some, n)
			}
		}
		return slices.Compact(some)
	}
	if cves := named("CVE-"); cves != nil {
		return cves
	}
	return append(named("GHSA-"), all[0])[:1]
}

type osvAffected struct {
	Package osvPkg
	Ranges  []struct {
		Type   string
		Events []map[string]string
	}
	Versions []string
}

// affected adds what one entry of an advisory says about versions. If all versions
// of the package come before an end, a range without one stops there.
func (s *opinion) affected(app *dockerApp, aff osvAffected, floor, end string) (repaired bool) {
	before := len(s.versions) + len(s.unclear) + len(s.out)
	for _, raw := range aff.Versions {
		plain, test, ok := app.bound(raw)
		switch raw = strings.TrimPrefix(raw, "v"); {
		case test:
			s.out = append(s.out, testOnly)
		case ok:
			s.versions = append(s.versions, plain)
		case numbered.MatchString(raw):
			s.versions = append(s.versions, raw)
		default:
			s.unclear = append(s.unclear, form)
		}
	}
	for _, r := range aff.Ranges {
		if r.Type == "GIT" {
			continue
		}
		for pair := range slices.Chunk(r.Events, 2) {
			from, starts := pair[0]["introduced"]
			switch {
			case !starts || len(pair[0]) != 1:
				s.unclear = append(s.unclear, form)
			case len(pair) == 1 && end != "":
				s.openModule(app, from, false, floor, end)
			case len(pair) == 1:
				s.unclear = append(s.unclear, openEnded)
			default:
				to, fixed := pair[1]["fixed"]
				last, isLast := pair[1]["last_affected"]
				if len(pair[1]) != 1 || !fixed && !isLast {
					s.unclear = append(s.unclear, form)
				} else {
					repaired = repaired || to != ""
					s.between(app, from, false, cmp.Or(to, last), isLast)
				}
			}
		}
	}
	if len(s.versions)+len(s.unclear)+len(s.out) == before {
		s.unclear = append(s.unclear, form)
	}
	return repaired
}

func (s *opinion) between(app *dockerApp, from string, after bool, to string, last bool) {
	switch text, ok := app.between(from, after, to, last); {
	case !ok:
		s.unclear = append(s.unclear, form)
	case text == "":
		s.out = append(s.out, testOnly)
	default:
		s.versions = append(s.versions, text)
	}
}

type nvdConfig struct {
	Operator string
	Negate   bool
	Nodes    []nvdNode
}

type nvdNode struct {
	Operator string
	Negate   bool
	CPEMatch []nvdMatch
}

type nvdMatch struct {
	Vulnerable            *bool
	Criteria              string
	VersionStartIncluding string
	VersionStartExcluding string
	VersionEndExcluding   string
	VersionEndIncluding   string
}

func (a asker) nvd(app *dockerApp, name string, day time.Time) (found []finding, err error) {
	ask := func(start int) string {
		return fmt.Sprintf("GET https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=2000&startIndex=%d&virtualMatchString=%s", start, name)
	}
	seen, total := map[string]bool{}, 0
	return found, a.chain(ask(0), func(ans answer) (string, error) {
		var page struct {
			StartIndex, TotalResults int
			Timestamp                string
			Vulnerabilities          []struct {
				CVE struct {
					ID, VulnStatus, LastModified, Published string
					Configurations                          []nvdConfig
				}
			}
		}
		err := json.Unmarshal(ans.Body, &page)
		had, came := len(found), len(page.Vulnerabilities)
		total = cmp.Or(total, page.TotalResults)
		if err != nil || page.StartIndex != had || came == 0 || page.TotalResults != total || had+came > total || publisherDay(page.Timestamp, day.Add(48*time.Hour)) < day.Add(-24*time.Hour).Format(time.DateOnly) {
			return "", away("NVD's answer about %s has %d records from %d on, of %d, at %s: %v", name, came, page.StartIndex, page.TotalResults, page.Timestamp, err)
		}
		for _, v := range page.Vulnerabilities {
			f := finding{ids: []string{v.CVE.ID}, published: publication(v.CVE.Published, ans.Day), date: publisherDay(v.CVE.LastModified, day.Add(24*time.Hour))}
			about := false
			for _, c := range v.CVE.Configurations {
				for i, node := range c.Nodes {
					for _, m := range node.CPEMatch {
						if strings.HasPrefix(m.Criteria, name+":") {
							about = true
							f.match(app, c, i, m)
						}
					}
				}
			}
			if v.CVE.VulnStatus == "Rejected" {
				f.opinion, about = opinion{out: []string{rejected}}, true
			} else if v.CVE.Configurations == nil {
				f.unclear, about = []string{awaiting}, true
			}
			if !about || seen[v.CVE.ID] || !recordID.MatchString(v.CVE.ID) {
				return "", away("NVD's record %q is there twice or is not about %s", v.CVE.ID, name)
			}
			seen[v.CVE.ID] = true
			found = append(found, f)
		}
		if len(found) < total {
			return ask(len(found)), nil
		}
		return "", nil
	})
}

// match adds what one product entry says. Its order of questions is that of the
// table in DESIGN.md, and what no question expects is not clear.
func (s *opinion) match(app *dockerApp, c nvdConfig, at int, m nvdMatch) {
	cpe := strings.Split(m.Criteria, ":")
	if len(cpe) != 13 || m.Vulnerable == nil {
		s.unclear = append(s.unclear, form)
		return
	}
	if cpe[9] == "*" && cpe[7] != "-" { // where older entries keep the edition
		cpe[7], cpe[9] = "*", cpe[7]
	}
	version, update, edition, target := cpe[5], cpe[6], cpe[9], cpe[10]
	to, from := cmp.Or(m.VersionEndExcluding, m.VersionEndIncluding), cmp.Or(m.VersionStartIncluding, m.VersionStartExcluding)
	plain := func(c string) bool { return c == "*" || c == "-" } // any, or none
	node, others := c.Nodes[at], "nothing"
	if c.Operator == "AND" {
		if others = ""; len(c.Nodes) == 2 && !c.Negate {
			others = c.Nodes[1-at].systems()
		}
	}
	switch {
	case !*m.Vulnerable, slices.Contains(app.NVDOtherTargetSW, target):
		s.out = append(s.out, notTheApp)
	case slices.Contains(app.NVDOtherEditions, edition):
		s.out = append(s.out, otherEd)
	case others == "windows":
		s.out = append(s.out, onlyWin)
	case others == "", !orOnly(c.Operator) && c.Operator != "AND", c.Negate, node.Negate, !orOnly(node.Operator),
		edition != "*" && !slices.Contains(app.NVDEditions, edition),
		!plain(target) && !slices.Contains(app.NVDTargetSW, target),
		!plain(cpe[7]) || !plain(cpe[8]) || !plain(cpe[11]) || !plain(cpe[12]),
		m.VersionEndExcluding != "" && m.VersionEndIncluding != "",
		m.VersionStartIncluding != "" && m.VersionStartExcluding != "":
		s.unclear = append(s.unclear, form)
	case !plain(update) && update != "stable":
		if _, test, ok := app.bound(version + "-" + update); ok && test && from+to == "" {
			s.out = append(s.out, testOnly)
		} else {
			s.unclear = append(s.unclear, form)
		}
	case to != "":
		s.between(app, from, m.VersionStartExcluding != "", to, m.VersionEndIncluding != "")
	case from != "" || plain(version):
		s.unclear = append(s.unclear, openEnded)
	default:
		if v, test, ok := app.bound(version); !ok {
			s.unclear = append(s.unclear, form)
		} else if test {
			s.out = append(s.out, testOnly)
		} else {
			s.versions = append(s.versions, v)
		}
	}
}

func orOnly(operator string) bool { return operator == "" || operator == "OR" }

// systems tells whether the other side of an "and" is only a system on which
// the app runs: linux if that is among them, windows if it is nothing else.
func (n nvdNode) systems() string {
	linux, windows := false, len(n.CPEMatch) > 0 && !n.Negate && orOnly(n.Operator)
	if !windows {
		return ""
	}
	for _, m := range n.CPEMatch {
		if m.Vulnerable == nil || *m.Vulnerable || !strings.HasPrefix(m.Criteria, "cpe:2.3:o:") {
			return ""
		}
		linux = linux || strings.HasPrefix(m.Criteria, "cpe:2.3:o:linux:") || strings.HasPrefix(m.Criteria, "cpe:2.3:o:*:")
		windows = windows && strings.HasPrefix(m.Criteria, "cpe:2.3:o:microsoft:windows")
	}
	if linux {
		return "linux"
	}
	return map[bool]string{true: "windows"}[windows]
}

// fingerprints reads all tags of an app. Each row is a fingerprint and the tags
// that stand on it. A tag without one, or not yet asked for, is only not covered.
func (a asker) fingerprints(app *dockerApp) (rows []Row, err error) {
	tags := map[string][]string{}
	for i := range app.Repos {
		r := &app.Repos[i]
		note := func(tag string, digests ...string) error {
			for _, d := range digests {
				m := digestHex.FindStringSubmatch(d)
				if d != "" && m == nil {
					return away("%s:%s has the fingerprint %q", r.Repo, tag, d)
				}
				if d != "" && r.version(tag) != "" {
					tags[m[1]] = append(tags[m[1]], r.Repo+":"+tag)
				}
			}
			return nil
		}
		switch r.Registry {
		case "hub":
			err = a.hub(r, note)
		case "quay":
			err = a.quay(r, note)
		case "ghcr":
			err = a.ghcr(r, note)
		}
		if err != nil {
			return nil, err
		}
	}
	for hex, on := range tags {
		rows = append(rows, Row{ID: hex, B: joinParts(on)})
	}
	return rows, nil
}

type noteTag func(tag string, digests ...string) error

type hubTag struct {
	Name, Digest string
	Images       []struct{ OS, Architecture, Digest string }
}

func (t hubTag) digests() []string {
	all := []string{t.Digest}
	for _, i := range t.Images {
		if i.OS == "linux" && (i.Architecture == "amd64" || i.Architecture == "arm64") {
			all = append(all, i.Digest)
		}
	}
	return all
}

func (a asker) hub(r *dockerRepo, note noteTag) error {
	pages, came := 0, 0
	address := "GET https://hub.docker.com/v2/repositories/" + r.Repo + "/tags"
	err := a.chain(address+"?page_size=100&ordering=last_updated", func(ans answer) (string, error) {
		var page struct {
			Count   int
			Next    string
			Results []hubTag
		}
		err := json.Unmarshal(ans.Body, &page)
		pages, came = pages+1, came+len(page.Results)
		if err != nil || len(page.Results) == 0 || page.Next == "" && page.Count != came {
			return "", away("%s has %d of %d tags: %v", r.Repo, came, page.Count, err)
		}
		for _, t := range page.Results {
			if err := note(t.Name, t.digests()...); err != nil {
				return "", err
			}
		}
		if page.Next == "" || pages == 10 {
			return "", nil
		}
		return ans.follow(page.Next)
	})
	if err != nil || r.GitHubReleases == "" {
		return err
	}
	var versions []string
	n := 1
	releases := func() string {
		return fmt.Sprintf("GET https://api.github.com/repos/%s/releases?per_page=100&page=%d", r.GitHubReleases, n)
	}
	err = a.chain(releases(), func(ans answer) (string, error) {
		var page []struct {
			Tag  string `json:"tag_name"`
			Test bool   `json:"prerelease"`
		}
		if err := json.Unmarshal(ans.Body, &page); err != nil || len(page) == 0 {
			return "", away("%s has no releases: %v", r.GitHubReleases, err)
		}
		for _, release := range page {
			if !release.Test {
				versions = append(versions, strings.TrimPrefix(release.Tag, "ray-"))
			}
		}
		if n++; !nextLink.MatchString(ans.Link) {
			return "", nil
		}
		return releases(), nil
	})
	if err != nil {
		return err
	}
	return a.single(r, versions, address+"/", func(tag string, ans answer) error {
		var t hubTag
		if err := json.Unmarshal(ans.Body, &t); err != nil || t.Name != tag {
			return away("%s:%s cannot be read: %v", r.Repo, tag, err)
		}
		return note(tag, t.digests()...)
	})
}

func (a asker) quay(r *dockerRepo, note noteTag) error {
	n := 1
	list := func() string {
		return fmt.Sprintf("GET https://quay.io/api/v1/repository/%s/tag/?limit=100&page=%d&onlyActiveTags=true", r.Repo, n)
	}
	return a.chain(list(), func(ans answer) (string, error) {
		var page struct {
			Page int
			More bool `json:"has_additional"`
			Tags []struct {
				Name     string
				Digest   string         `json:"manifest_digest"`
				Children map[string]any `json:"child_manifests_presence"`
			}
		}
		if err := json.Unmarshal(ans.Body, &page); err != nil || page.Page != n || len(page.Tags) == 0 {
			return "", away("page %d of %s has %d tags: %v", n, r.Repo, len(page.Tags), err)
		}
		for _, t := range page.Tags {
			if err := note(t.Name, append(slices.Collect(maps.Keys(t.Children)), t.Digest)...); err != nil {
				return "", err
			}
		}
		if n++; !page.More {
			return "", nil
		}
		return list(), nil
	})
}

func (a asker) ghcr(r *dockerRepo, note noteTag) error {
	address := "GET https://ghcr.io/v2/" + r.Repo
	var tags []string
	err := a.chain(address+"/tags/list?n=1000", func(ans answer) (string, error) {
		var page struct{ Tags []string }
		if err := json.Unmarshal(ans.Body, &page); err != nil || len(page.Tags) == 0 {
			return "", away("%s has no tags: %v", r.Repo, err)
		}
		tags = append(tags, page.Tags...)
		if next := nextLink.FindStringSubmatch(ans.Link); next != nil {
			return ans.follow(next[1])
		}
		return "", nil
	})
	if err != nil {
		return err
	}
	return a.single(r, tags, address+"/manifests/", func(tag string, ans answer) error {
		var m struct {
			Config    *struct{} // of an image for one system only
			Manifests []struct {
				Digest   string
				Platform struct{ OS, Architecture string }
			}
		}
		if err := json.Unmarshal(ans.Body, &m); err != nil || m.Manifests == nil && m.Config == nil {
			return away("%s:%s cannot be read: %v", r.Repo, tag, err)
		}
		t := hubTag{Digest: ans.Digest}
		for _, child := range m.Manifests {
			t.Images = append(t.Images, struct{ OS, Architecture, Digest string }{child.Platform.OS, child.Platform.Architecture, child.Digest})
		}
		return note(tag, t.digests()...)
	})
}

// single asks for release tags one by one, the newest first, as far as they are
// wanted. If the network stops answering, the rest waits for another day.
func (a asker) single(r *dockerRepo, tags []string, address string, read func(tag string, ans answer) error) error {
	tags = slices.DeleteFunc(slices.Compact(slices.Sorted(slices.Values(tags))), func(t string) bool { return r.version(t) == "" })
	slices.SortStableFunc(tags, func(a, b string) int { c, _ := order(r.version(b), r.version(a)); return c })
	for i, tag := range tags {
		if !a.want(i, r.Repo+":"+tag, address+tag) {
			continue
		}
		ans, err := a.ask(address + tag)
		if errors.Is(err, errGone) {
			continue
		} else if err != nil {
			return nil
		}
		if err := read(tag, ans); err != nil {
			return err
		}
	}
	return nil
}
