package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed docker_apps.json
var dockerAppsJSON []byte

//go:embed corrections.tsv
var correctionsTSV []byte

// DESIGN.md explains the fields.
type dockerApp struct {
	MakerLicensePrefix bool         `json:"maker_license_prefix"`
	Makers             []string     `json:"makers"`
	MakerPackages      []string     `json:"maker_packages"`
	MakerOther         []string     `json:"maker_other"`
	Name               string       `json:"name"`
	Scheme             string       `json:"scheme"`
	AliasPrefix        bool         `json:"alias_prefix"`
	Repos              []dockerRepo `json:"repos"`
	OSV                []osvPkg     `json:"osv"`
	NVDCPE             string       `json:"nvd_cpe"`
	NVDExtraCPEs       []string     `json:"nvd_extra_cpes"`
	NVDEditions        []string     `json:"nvd_editions"`
	NVDOtherEditions   []string     `json:"nvd_other_editions"`
	NVDTargetSW        []string     `json:"nvd_target_sw"`
	NVDOtherTargetSW   []string     `json:"nvd_other_target_sw"`
}

type dockerRepo struct {
	Registry       string `json:"registry"`
	Repo           string `json:"repo"`
	Tags           string `json:"tag_re"`
	GitHubReleases string `json:"github_releases"`
	tags           *regexp.Regexp
	app            *dockerApp
}

type osvPkg struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Before    string `json:"before,omitempty"`
}

var dockerFP = kind{
	name:    "docker-fingerprints",
	notice:  "Public container manifest fingerprints (128-bit SHA-256 prefixes) mapped to app and exact version, read from Docker Hub, Quay.io and GHCR public tag metadata without pulling image layers.",
	archive: regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})_docker-fingerprints\.zip$`),
	rowID:   regexp.MustCompile(`^[0-9a-f]{32}$`),
	known:   10_000, maxRows: 250_000, maxUnclear: 250_000,
}

var dockerVulns = kind{
	name:    "docker-vulns",
	notice:  "Security holes for curated Docker apps, joined from maker advisories, OSV.dev (CC BY 4.0 / Apache-2.0), NVD (U.S. Government public domain), and CISA KEV (CC0 1.0). CVE List data: Copyright © The MITRE Corporation, under the CVE Terms of Use.",
	archive: regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})_docker-vulns\.zip$`),
	rowID:   regexp.MustCompile(`^[a-z0-9-]+/[A-Za-z0-9._-]+$`),
	known:   4_200, maxRows: 100_000, maxUnclear: 100_000,
}

var (
	digestHex = regexp.MustCompile(`^sha256:([0-9a-f]{32})[0-9a-f]{32}$`)
	leading   = regexp.MustCompile(`^[0-9.]+`)
	numbered  = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]*$`)
	// testVersion says for each scheme how a test version of X is written.
	testVersion = map[string]*regexp.Regexp{
		"pep440":  regexp.MustCompile(`(?i)^([0-9]{1,18}(?:\.[0-9]{1,18})*)(?:[-.]?(?:a|b|rc|alpha|beta|dev|pre|nightly)[0-9]*)+$`),
		"semver":  regexp.MustCompile(`(?i)^([0-9]{1,18}(?:\.[0-9]{1,18})*)(?:(?:[-.]?(?:alpha|beta|rc|pre|dev|nightly|ci|ea|milestone|m)\.?[0-9]*)+|-(?:0\.)?[0-9]{14}-[0-9a-f]{12})$`),
		"numeric": regexp.MustCompile(`(?i)^([0-9]{1,18}(?:\.[0-9]{1,18})*)-(?:alpha|beta|rc|pre|dev|nightly)(?:[._]?[0-9]+)?$`),
	}
)

// The table, and the way from a name to its app and from a repository to its own.
var dockerApps, appNamed, repoNamed = func() (apps []dockerApp, byName map[string]*dockerApp, byRepo map[string]*dockerRepo) {
	if err := json.Unmarshal(dockerAppsJSON, &apps); err != nil {
		panic("docker_apps.json: " + err.Error())
	}
	byName, byRepo = map[string]*dockerApp{}, map[string]*dockerRepo{}
	for i := range apps {
		byName[apps[i].Name] = &apps[i]
		for j := range apps[i].Repos {
			r := &apps[i].Repos[j]
			r.app, r.tags = &apps[i], regexp.MustCompile(r.Tags)
			byRepo[r.Repo] = r
		}
	}
	return apps, byName, byRepo
}()

// parts names everything of which a day must hold the answers, in their order.
func (k *kind) parts() []string {
	names := slices.Sorted(maps.Keys(appNamed))
	if k.dockerVulns() {
		names = append(names, kev)
		slices.Sort(names)
	}
	return names
}

// version returns the finished version that a tag names, or nothing.
func (r *dockerRepo) version(tag string) string {
	if m := r.tags.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	return ""
}

// bound reads a version: its plain number, and whether it is only a test version of it.
func (a *dockerApp) bound(raw string) (plain string, test, ok bool) {
	raw = strings.TrimSuffix(strings.TrimPrefix(raw, "v"), "+incompatible")
	if plainVersion.MatchString(raw) {
		return raw, false, true
	}
	if m := testVersion[a.Scheme].FindStringSubmatch(raw); m != nil {
		return m[1], true, true
	}
	return "", false, false
}

// between writes a range for finished versions only. It is empty if just test
// versions lie in it, and not ok if it cannot be read or holds nothing at all.
func (a *dockerApp) between(from string, after bool, to string, last bool) (text string, ok bool) {
	s := span{after: after, last: last}
	fromTest, toTest := false, false
	if s.to, toTest, ok = a.bound(to); !ok {
		return "", false
	}
	if from != "" && (from != "0" || after) {
		if s.from, fromTest, ok = a.bound(from); !ok {
			return "", false
		}
	}
	s.after, s.last = s.after && !fromTest, s.last && !toTest
	switch c, _ := order(cmp.Or(s.from, "0"), s.to); {
	case c > 0 || c == 0 && s.from != "" && toTest && !fromTest:
		return "", false
	case c == 0 && s.last && !s.after:
		return s.to, true
	case c == 0 && (s.after || !s.last):
		return "", fromTest || toTest
	}
	return s.String(), true
}

// readSpan reads a part of a hole's versions back.
func readSpan(part string) (s span, ok bool) {
	if plainVersion.MatchString(part) {
		return span{from: part, to: part, last: true}, true
	}
	m := spanForm.FindStringSubmatch(part)
	if m == nil || m[4] == "" {
		return s, false
	}
	s = span{from: m[2], to: m[4], after: m[1] == ">", last: m[3] == "<="}
	return s, s.proved() && s.String() == part && (s.from != "0" || s.after)
}

// validRanges tells whether a text is made of versions and closed ranges, and
// written in the one right way.
func validRanges(text string) bool {
	parts := strings.Fields(text)
	return len(parts) > 0 && joinParts(parts) == text && !slices.ContainsFunc(parts, func(p string) bool {
		_, ok := readSpan(p)
		return !ok && !numbered.MatchString(p)
	})
}

func joinParts(parts []string) string {
	return strings.Join(slices.Compact(slices.Sorted(slices.Values(parts))), " ")
}

// point is a place just before (-1), at (0) or just after (1) a version.
type point struct {
	version string
	side    int
}

func (s span) has(p point) bool {
	from, _ := order(p.version, cmp.Or(s.from, "0"))
	to, _ := order(p.version, s.to)
	from, to = cmp.Or(from, p.side), cmp.Or(to, p.side)
	return (from > 0 || from == 0 && !s.after) && (to < 0 || to == 0 && s.last)
}

// holds tells whether all versions that one text means are in the other one.
// Between two ends that stand in either of them nothing changes, so it is enough
// to look at the ends and at both sides of each.
func holds(now, before string) bool {
	now, _ = splitDoubt(now)
	before, _ = splitDoubt(before)
	var spans []span
	points := []point{{"0", 0}}
	note := func(part string) (s span, ok bool) {
		if s, ok = readSpan(part); ok {
			for _, end := range []string{cmp.Or(s.from, "0"), s.to} {
				points = append(points, point{end, -1}, point{end, 0}, point{end, 1})
			}
		}
		return s, ok
	}
	for part := range strings.FieldsSeq(now) {
		if s, ok := note(part); ok {
			spans = append(spans, s)
		}
	}
	in := func(p point) bool { return slices.ContainsFunc(spans, func(s span) bool { return s.has(p) }) }
	for part := range strings.FieldsSeq(before) {
		if slices.Contains(strings.Fields(now), part) {
			continue
		}
		s, ok := note(part)
		if !ok { // such as 1.0.19.post1, which comes just after 1.0.19
			if !in(point{strings.TrimRight(leading.FindString(part), "."), 1}) {
				return false
			}
			continue
		}
		if slices.ContainsFunc(points, func(p point) bool { return s.has(p) && !in(p) }) {
			return false
		}
	}
	return true
}

// correction is one reviewed line of corrections.tsv.
type correction struct{ list, id, value, expected string }

var corrections = readCorrections(correctionsTSV)

func readCorrections(data []byte) (all []correction) {
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSuffix(line, "\n"); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		k := kinds[f[0]]
		if k == nil || !k.docker() || len(f) != 7 || slices.Contains(f, "") || !k.rowID.MatchString(f[1]) || seen[f[1]] ||
			f[2] != nothing && !k.validAnswer(f[1], f[2]) ||
			f[6] != "absent" && f[6] != nothing && !k.validAnswer(f[1], f[6]) {
			panic("corrections.tsv cannot be read: " + line)
		}
		seen[f[1]] = true
		all = append(all, correction{f[0], f[1], f[2], f[6]})
	}
	return all
}

func (k *kind) corrected(id string) bool {
	return slices.ContainsFunc(corrections, func(c correction) bool { return c.list == k.name && c.id == id })
}

// validAnswer tells whether a list can say this of an entry, without CISA's mark.
func (k *kind) validAnswer(id, value string) bool {
	if k.dockerVulns() {
		app, _, _ := strings.Cut(id, "/")
		proof, u := splitDoubt(value)
		if appNamed[app] == nil || value == "" || proof == "" && u != value {
			return false
		}
		return (proof == "" || validRanges(proof)) && (u == "" || u == "U" || u == "U!" || strings.HasPrefix(u, "U<") && plainVersion.MatchString(u[2:]))
	}
	app, version, ok := strings.Cut(value, " ")
	return value == "U" || ok && appNamed[app] != nil && numbered.MatchString(version)
}

func (p osvPkg) bounds() (string, string) {
	if i := strings.LastIndex(p.Name, "/v"); p.Ecosystem == "Go" && i >= 0 {
		if n, err := strconv.Atoi(p.Name[i+2:]); err == nil && n >= 2 && strconv.Itoa(n) == p.Name[i+2:] {
			return strconv.Itoa(n) + ".0.0", strconv.Itoa(n+1) + ".0.0"
		}
	}
	return "", p.Before
}

func (s *opinion) openModule(app *dockerApp, from string, after bool, floor, end string) {
	plain, _, _ := app.bound(from)
	if c, _ := order(plain, floor); c < 0 {
		from, after = floor, false
	}
	s.between(app, from, after, end, false)
}
