package main

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const mattermostFeed = "GET https://securityupdates.mattermost.com/security_updates.json"

var (
	ghsaID      = regexp.MustCompile(`^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`)
	issueID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	branchRange = regexp.MustCompile(`^([0-9]+\.[0-9]+)\.x\s*<=\s*([0-9]+\.[0-9]+\.[0-9]+)$`)
	spaceBounds = regexp.MustCompile(`^(>=?\s*[^\s,<>]+)\s+(<=?.*)$`)
	numericPage = regexp.MustCompile(`^https://api\.github\.com/repositories/[0-9]+/security-advisories\?`)
	comparison  = regexp.MustCompile(`^(>=|<=|<|>|=)?\s*([^\s<>=]+)$`)
)

type advisory struct {
	GHSA            string `json:"ghsa_id"`
	CVE             string `json:"cve_id"`
	State           string
	Published       string `json:"published_at"`
	Updated         string `json:"updated_at"`
	Withdrawn       string `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct{ Name *string }
		Range   string `json:"vulnerable_version_range"`
		Patch   string `json:"patched_versions"`
	}
}

func (a asker) maker(app *dockerApp, feed string) (found []finding, err error) {
	q := "GET https://api.github.com/repos/" + feed + "/security-advisories?per_page=100&state=published"
	if feed == "mattermost" {
		q = mattermostFeed
	}
	seen := map[string]bool{}
	err = a.chain(q, func(ans answer) (string, error) {
		if q == mattermostFeed {
			var rows []json.RawMessage
			if json.Unmarshal(ans.Body, &rows) != nil {
				return "", away("empty or unreadable Mattermost feed")
			}
			for _, raw := range rows {
				var m updateNotice
				if json.Unmarshal(raw, &m) != nil || seen[string(raw)] {
					return "", away("bad or repeated Mattermost notice")
				}
				seen[string(raw)] = true
				if m.Issue == "Issue Identifier" && m.Platform == "Issue Platform" {
					continue
				}
				f, err := m.read(app, ans.Day)
				if err != nil {
					return "", err
				}
				found = append(found, f)
			}
			if len(found) == 0 {
				return "", away("no Mattermost notices")
			}
			return "", nil
		}
		var page []advisory
		if json.Unmarshal(ans.Body, &page) != nil || len(page) == 0 || len(page) > 100 {
			return "", away("bad advisory page for %s", feed)
		}
		for _, n := range page {
			if !ghsaID.MatchString(n.GHSA) || seen[n.GHSA] || n.State != "published" || n.CVE != "" && !recordID.MatchString(n.CVE) {
				return "", away("bad or repeated advisory %q in %s", n.GHSA, feed)
			}
			seen[n.GHSA] = true
			f := makerFinding(n.GHSA, n.CVE, n.Updated, ans.Day)
			f.published = publication(n.Published, ans.Day)
			switch {
			case n.Withdrawn != "":
				f.out = []string{rejected}
			case len(n.Vulnerabilities) == 0:
				f.unclear = []string{form}
			default:
				for _, v := range n.Vulnerabilities {
					if v.Package.Name == nil {
						f.join(opinion{unclear: []string{form}})
						continue
					}
					pkg := strings.ToLower(strings.TrimSpace(*v.Package.Name))
					if strings.TrimSpace(v.Patch) == "" && slices.Contains(app.MakerPackages, pkg) {
						_, end := app.module(pkg).bounds()
						f.unrepaired = f.unrepaired || end == ""
					}
					f.makerRanges(app, pkg, []string{v.Range}, v.Patch)
				}
			}
			found = append(found, f)
		}
		if next := nextLink.FindStringSubmatch(ans.Link); next != nil {
			base, _, _ := strings.Cut(q, "?")
			if numericPage.MatchString(next[1]) || strings.HasPrefix(next[1], base+"?") {
				return "GET " + next[1], nil
			}
			return ans.follow(next[1])
		}
		if strings.Contains(ans.Link, "next") {
			return "", away("bad next link for %s", feed)
		}
		return "", nil
	})
	return found, err
}

func makerFinding(id, cve, date, day string) finding {
	f := finding{ids: []string{id}, date: publisherDay(date, dayAfter(day))}
	if cve != "" {
		f.ids, f.others = []string{cve}, []string{id}
	}
	return f
}

type updateNotice struct {
	Issue             string `json:"issue_id"`
	CVE               string `json:"cve_id"`
	Date              string `json:"fix_release_date"`
	Platform, Details string
	Fix               json.RawMessage `json:"fix_versions"`
	Affected          []string        `json:"affected_versions"`
}

func (m updateNotice) read(app *dockerApp, day string) (finding, error) {
	id, extra, _ := strings.Cut(m.Issue, ",")
	if id == "N/A" {
		id = "NA-" + strings.ReplaceAll(m.Platform, " ", "") + "-" + m.Date
	}
	cve := strings.TrimSpace(m.CVE)
	if cve == "n/a" {
		cve = ""
	}
	if extra != "" {
		if cve != "" && cve != strings.TrimSpace(extra) {
			return finding{}, away("two CVEs for %q", id)
		}
		cve = strings.TrimSpace(extra)
	}
	if !issueID.MatchString(id) || cve != "" && !recordID.MatchString(cve) {
		return finding{}, away("bad Mattermost number %q or %q", id, cve)
	}
	f := makerFinding(id, cve, m.Date, day)
	if strings.HasPrefix(m.Details, "Details on the security update") {
		m.Affected = nil
	}
	for i, r := range m.Affected {
		if b := branchRange.FindStringSubmatch(strings.TrimSpace(r)); b != nil && strings.HasPrefix(b[2], b[1]+".") {
			m.Affected[i] = ">=" + b[1] + ".0,<=" + b[2]
		}
	}
	f.published = publication(m.Date, day)
	f.makerRanges(app, m.Platform, m.Affected, "")
	if len(f.unclear) > 0 && slices.Contains(app.MakerPackages, strings.ToLower(strings.TrimSpace(m.Platform))) {
		f.end = m.repair()
	}
	return f, nil
}

func (m updateNotice) repair() string {
	var fixes []string
	if json.Unmarshal(m.Fix, &fixes) != nil {
		return ""
	}
	end := ""
	for i, raw := range fixes {
		raw = strings.TrimSpace(raw)
		if i > 0 {
			raw = strings.TrimPrefix(raw, "and ")
		}
		for piece := range strings.SplitSeq(raw, " and ") {
			v := strings.TrimPrefix(strings.TrimSpace(piece), "v")
			if !plainVersion.MatchString(v) {
				return ""
			}
			end = later(end, v)
		}
	}
	return end
}

// A bare Metabase release omits the license component.
func (app *dockerApp) makerVersion(v string) string {
	if app.MakerLicensePrefix {
		v = strings.TrimPrefix(v, "v")
		if first, _, ok := strings.Cut(v, "."); ok && first != "0" && first != "1" && plainVersion.MatchString(v) {
			return "0." + v
		}
	}
	return v
}

func (s *opinion) makerRanges(app *dockerApp, pkg string, ranges []string, patch string) {
	pkg = strings.ToLower(strings.TrimSpace(pkg))
	switch {
	case slices.Contains(app.MakerOther, pkg):
		s.out = append(s.out, notTheApp)
	case !slices.Contains(app.MakerPackages, pkg) || len(ranges) == 0:
		s.join(opinion{unclear: []string{form}})
	default:
		fixes := strings.Split(strings.ReplaceAll(patch, "||", ","), ",")
		end := ""
		complete := true
		valid := fixes[:0]
		for _, raw := range fixes {
			v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), ">="))
			v = app.makerVersion(strings.TrimSuffix(v, "-stable"))
			if app.MakerLicensePrefix && strings.HasPrefix(v, "x.") {
				v = "0" + v[1:]
			}
			fix, test, ok := app.bound(v)
			if app.MakerLicensePrefix {
				if strings.HasPrefix(fix, "1.") {
					continue
				}
				ok = ok && strings.HasPrefix(fix, "0.")
			}
			complete = complete && ok
			end = later(end, fix)
			if test {
				fix = ""
			}
			valid = append(valid, fix)
		}
		fixes = valid
		for _, r := range ranges {
			arms := strings.Split(r, "||")
			for _, arm := range arms {
				o := makerArm(app, pkg, arm, patch, len(arms) == 1)
				if len(o.versions) > 0 {
					bound, _ := readSpan(o.versions[0])
					for _, fix := range fixes {
						if fix == "" {
							continue
						}
						c, _ := order(bound.to, fix)
						if bound.has(point{fix, 0}) || len(arms) == 1 && len(fixes) == 1 && !bound.last && c != 0 {
							o.unclear = []string{form}
							break
						}
					}
				}
				if o.unclear != nil && complete {
					o.end = end
				}
				s.join(o)
			}
		}
	}
}

// An arm is one intersection. Do not turn two lower or upper limits into a union.
func makerArm(app *dockerApp, pkg, arm, patch string, single bool) opinion {
	bad := opinion{unclear: []string{form}}
	if low, high, dash := strings.Cut(strings.TrimSpace(arm), " - "); dash {
		i := strings.LastIndexByte(high, '.') + 1
		if !single || i == 0 || !plainVersion.MatchString(low) || !plainVersion.MatchString(high) {
			return bad
		}
		last, _ := strconv.Atoi(high[i:])
		if strings.TrimSpace(patch) != high[:i]+strconv.Itoa(last+1) {
			return bad
		}
		arm = ">=" + low + ",<=" + high
	}
	arm = spaceBounds.ReplaceAllString(strings.TrimSpace(arm), "$1,$2")
	var b span
	for term := range strings.SplitSeq(arm, ",") {
		m := comparison.FindStringSubmatch(strings.TrimSpace(term))
		if m == nil {
			return bad
		}
		m[2] = app.makerVersion(m[2])
		switch m[1] {
		case ">=", ">":
			if b.from != "" {
				return bad
			}
			b.from, b.after = m[2], m[1] == ">"
		case "<=", "<":
			if b.to != "" {
				return bad
			}
			b.to, b.last = m[2], m[1] == "<="
		default:
			if b.from != "" || b.to != "" {
				return bad
			}
			b.from, b.to, b.last = m[2], m[2], true
		}
	}
	if b.to == "" {
		if _, _, ok := app.bound(b.from); !ok {
			return bad
		}
		if low, end := app.module(pkg).bounds(); low != "" && strings.TrimSpace(patch) == "" {
			var o opinion
			o.openModule(app, b.from, b.after, low, end)
			return o
		}
		return opinion{unclear: []string{openEnded}}
	}
	var o opinion
	o.between(app, b.from, b.after, b.to, b.last)
	return o
}

func (app *dockerApp) module(pkg string) osvPkg {
	for _, p := range app.OSV {
		if p.Ecosystem == "Go" && strings.ToLower(p.Name) == pkg {
			return p
		}
	}
	return osvPkg{}
}
