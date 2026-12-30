package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/semver"
)

// hides makes a source not answer for one part.
func hides(part string) func(string, *int, *answer) {
	return func(question string, status *int, _ *answer) {
		app, ours := appNamed[part], part == kev && "GET "+strings.TrimPrefix(question, "GET ") == kevAddress
		if app != nil {
			for _, p := range app.OSV {
				ours = ours || strings.Contains(question, `"`+p.Name+`"`)
			}
			ours = ours || strings.HasSuffix(question, "="+app.NVDCPE)
			for _, r := range app.Repos {
				ours = ours || strings.Contains(question, "/"+r.Repo+"/tag")
			}
		}
		if ours {
			*status = http.StatusServiceUnavailable
		}
	}
}

// TestDockerHoleDays lets two apps live through random days, and asks after each
// one what must always hold.
func TestDockerHoleDays(t *testing.T) {
	s := everything()
	s.small(t, &dockerVulns)
	s.size = 100
	r := rand.New(rand.NewPCG(5, 6))
	apps := []string{"gitlab", "wordpress"} // NVD alone speaks of them
	start := s.edition(t, &dockerVulns, nil, dayNumber(0))
	happened := map[string]int{}
	for life := range 20 {
		last := start
		for _, name := range apps {
			s.nvd[appNamed[name].NVDCPE] = everything().nvd[appNamed[name].NVDCPE]
		}
		s.kev = everything().kev
		for day := 1; day < 9; day++ {
			s.spoil = nil
			silent := ""
			for _, name := range apps {
				cpe := appNamed[name].NVDCPE
				all := slices.Clone(s.nvd[cpe])
				i := r.IntN(len(all))
				id := all[i]["id"].(string)
				say := func(entries ...any) { all[i] = nvdRecord(id, entries...) }
				switch what := r.IntN(9); what {
				case 0: // the hole vanishes
					if len(all) > 2 {
						all = slices.Delete(all, i, i+1)
					}
				case 1, 2: // other versions
					a := r.IntN(9)
					say(alone(product(cpe, "*", "*", "*", "*", "versionStartIncluding", v(a), "versionEndIncluding", v(a+r.IntN(3)))))
				case 3:
					say(alone(product(cpe, "*", "*", "*", "*")))
				case 4:
					say(alone(product(cpe, v(3), "rc1", "*", "*")))
				case 5:
					s.kev = append(slices.Clone(s.kev), id)
				case 6:
					if i := r.IntN(len(s.kev)); len(s.kev) > 20 {
						s.kev = slices.Delete(slices.Clone(s.kev), i, i+1)
					}
				case 7:
					all = append(all, nvdRecord(fmt.Sprintf("CVE-2027-%d", 1000+life*100+day), alone(product(cpe, v(5), "*", "*", "*"))))
				case 8:
					if silent == "" {
						silent = []string{name, name, kev}[r.IntN(3)]
						s.spoil = hides(silent)
					}
				}
				s.kev = slices.Compact(slices.Sorted(slices.Values(s.kev)))
				s.nvd[cpe] = all
			}
			e := s.edition(t, &dockerVulns, last, dayNumber(day))
			bad := func(id, format string, args ...any) {
				t.Errorf("life %d day %d: %s, was %+v, is %+v: %s", life, day, id, last.byID()[id], e.byID()[id], fmt.Sprintf(format, args...))
			}
			for _, part := range dockerVulns.parts() {
				if (e.Away[part] != "") != (part == silent) && part != kev {
					bad(part, "away %q, and %q was silent", e.Away[part], silent)
				}
				if want := map[bool]time.Time{true: last.Parts[part], false: e.Source}[e.Away[part] != ""]; !e.Parts[part].Equal(want) {
					bad(part, "its date is %v", e.Parts[part])
				}
				if part != kev && !slices.Contains(apps, part) && !maps.Equal(e.rowsOf(part), start.rowsOf(part)) || part == silent && !maps.Equal(e.rowsOf(part), last.rowsOf(part)) {
					bad(part, "its rows changed")
				}
			}
			now := e.byID()
			for _, old := range last.Rows {
				is, there := now[old.ID]
				app, number, _ := strings.Cut(old.ID, "/")
				var record obj
				for _, rec := range s.nvd[appNamed[app].NVDCPE] {
					if rec["id"] == number {
						record = rec
					}
				}
				if !there && old.Code != "R" || slices.Contains(apps, app) && app != silent && record == nil && is.Code == "R" && old.Code != "R" {
					bad(old.ID, "a hole is lost")
				}
				if slices.Contains(apps, app) && app != silent && record == nil && old.Code == "Y" && old.A != "K" {
					happened["gone"]++
					if is.Code != "U" || is.Why != gone {
						bad(old.ID, "its source does not speak of it any more")
					}
				}
				if (old.A == "K" || is.Code == "U") && old.hasProof() {
					if !is.hasProof() {
						bad(old.ID, "the versions of an attacked hole are forgotten")
						continue
					}
					has := numbersIn(t, is.B)
					for _, n := range numbersIn(t, old.B) {
						if !slices.Contains(has, n) {
							bad(old.ID, "version %s of an attacked hole is lost", v(n))
						}
					}
					if is.Why == kept && old.Why != kept {
						happened[kept]++
					}
				}
			}
			for id, is := range now {
				_, number, _ := strings.Cut(id, "/")
				if e.Away[kev] == "" && (is.A == "K") != slices.Contains(s.kev, number) {
					bad(id, "attacked or not is wrong")
				} else if e.Away[kev] != "" {
					happened[kev]++
				}
			}
			last = e
		}
	}
	if happened["gone"] < 20 || happened[kept] < 10 || happened[kev] == 0 {
		t.Errorf("too little happened: %v", happened)
	}
}

// TestDockerTagDays moves tags between images for many days. The list must say
// what all tags ever seen on an image mean together, and an app that makes too
// much unclear must only stop itself.
func TestDockerTagDays(t *testing.T) {
	s := everything()
	s.small(t, &dockerFP)
	s.size = 10
	r := rand.New(rand.NewPCG(7, 8))
	start := s.edition(t, &dockerFP, nil, dayNumber(0))
	names := []string{"n8n", "metabase", "wordpress"}
	happened := map[string]int{}
	for life := range 40 {
		last, ever := start, map[string]map[string]bool{} // answers by fingerprint
		for _, row := range start.Rows {
			ever[row.ID] = map[string]bool{row.A: true}
		}
		for _, name := range names {
			s.tags[appNamed[name].Repos[0].Repo] = everything().tags[appNamed[name].Repos[0].Repo]
		}
		for day := 1; day < 7; day++ {
			today, flood := map[string]map[string]bool{}, ""
			for _, name := range names {
				repo, today1 := appNamed[name].Repos[0].Repo, []hubTag{}
				many := 1 + r.IntN(4)
				if r.IntN(12) == 0 && flood == "" {
					many, flood = 25, name
				}
				s.tags[repo] = nil
				tag := func(v string) string {
					if name == "metabase" {
						return "v0" + v[1:]
					}
					return strings.TrimSuffix(tagOf(name, 0), "1.0.0") + v
				}
				for i := range many {
					version := fmt.Sprintf("1.%d.%d", r.IntN(2), r.IntN(3))
					image := 70000 + r.IntN(12)
					if name == "metabase" && r.IntN(2) == 0 {
						version += ".7"
					}
					if many == 25 { // 25 new images, each with two versions
						version, image = fmt.Sprintf("8.0.%d", i), 80000+life*1000+day*100+i
						s.tag(repo, tag(fmt.Sprintf("8.1.%d", i)), image, image)
					}
					s.tag(repo, tag(version), image, image)
				}
				for _, tag := range s.tags[repo] { // a name stands on one image only
					if !slices.ContainsFunc(today1, func(o hubTag) bool { return o.Name == tag.Name }) {
						today1 = append(today1, tag)
					}
				}
				for _, tag := range today1 {
					hex := tag.Digest[len("sha256:"):][:32]
					if today[hex] == nil {
						today[hex] = map[string]bool{}
					}
					today[hex][name+" "+strings.TrimPrefix(tag.Name, "v")] = name != flood
				}
				s.tags[repo] = today1
			}
			e := s.edition(t, &dockerFP, last, dayNumber(day))
			for hex, answers := range today {
				for a, counts := range answers {
					if counts {
						if ever[hex] == nil {
							ever[hex] = map[string]bool{}
						}
						ever[hex][a] = true
					}
				}
			}
			if flood != "" {
				happened["flood"]++
			}
			for _, part := range dockerFP.parts() {
				if (e.Away[part] == tooVague) != (part == flood) || (e.Away[part] == "") == (part == flood) {
					t.Errorf("life %d day %d: %s is away %q, flood in %q", life, day, part, e.Away[part], flood)
				}
			}
			if len(e.Rows) != len(ever) {
				t.Fatalf("life %d day %d: %d fingerprints, want %d", life, day, len(e.Rows), len(ever))
			}
			for _, row := range e.Rows {
				all := slices.SortedFunc(maps.Keys(ever[row.ID]), func(a, b string) int { return len(b) - len(a) })
				want := all[0]
				for _, a := range all {
					if a != want && (want != a+".7" || !strings.HasPrefix(a, "metabase ")) {
						want = unknown
					}
				}
				if want == unknown {
					happened["U"]++
				} else if len(all) > 1 {
					happened["alias"]++
				}
				if row.A != want {
					t.Errorf("life %d day %d: %s says %q, its tags say %q", life, day, row.ID, row.A, all)
				}
			}
			last = e
		}
	}
	if happened["flood"] < 5 || happened["U"] < 50 || happened["alias"] < 5 {
		t.Errorf("too little happened: %v", happened)
	}
}

// TestDockerLimits: the last change that is allowed, and the first that is not.
func TestDockerLimits(t *testing.T) {
	markLimit := 2 + len(dockerApps)/10
	cpe := appNamed["gitlab"].NVDCPE
	open := func(id string) obj { return nvdRecord(id, alone(product(cpe, "*", "*", "*", "*"))) }
	for _, c := range []struct {
		name string
		k    *kind
		edit func(s *publishers)
		part string
		want string
	}{
		{"20 new U", &dockerVulns, func(s *publishers) {
			for i := range 20 {
				s.nvd[cpe] = append(s.nvd[cpe], open(fmt.Sprintf("CVE-2027-%d", 1000+i)))
			}
		}, "gitlab", ""},
		{"21 new U", &dockerVulns, func(s *publishers) {
			for i := range 21 {
				s.nvd[cpe] = append(s.nvd[cpe], open(fmt.Sprintf("CVE-2027-%d", 1000+i)))
			}
		}, "gitlab", tooVague},
		// gitlab has 5 known holes, and one of them is attacked.
		{"2 of 5 lost", &dockerVulns, func(s *publishers) {
			for _, r := range s.nvd[cpe][3:] {
				r["vulnStatus"] = "Rejected"
			}
		}, "gitlab", ""},
		{"3 of 5 lost", &dockerVulns, func(s *publishers) {
			for _, r := range s.nvd[cpe][2:] {
				r["vulnStatus"] = "Rejected"
			}
		}, "gitlab", tooFew},
		// One extra number in the catalogue is outside the list.
		{"at the mark loss limit", &dockerVulns, func(s *publishers) { s.kev = s.kev[markLimit+1:] }, kev, ""},
		{"over the mark loss limit", &dockerVulns, func(s *publishers) { s.kev = s.kev[markLimit+2:] }, kev, tooFew},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := everything()
			s.small(t, c.k)
			was := s.edition(t, c.k, nil, dayNumber(0))
			c.edit(s)
			e := s.edition(t, c.k, was, dayNumber(1))
			if e.Away[c.part] != c.want || len(e.Away) > 1 {
				t.Errorf("away: %v, want %s %q", e.Away, c.part, c.want)
			}
			if c.want != "" && (!maps.Equal(e.rowsOf(c.part), was.rowsOf(c.part)) || !e.Parts[c.part].Equal(was.Source)) {
				t.Errorf("%s did not stay as it was", c.part)
			}
		})
	}
}

// TestDockerNewNumber: a hole that was known by its GitHub number gets a CVE number.
func TestDockerNewNumber(t *testing.T) {
	s := everything()
	s.small(t, &dockerVulns)
	record := s.osv["n8n"][2]
	cve := record["aliases"].(list)[0].(string)
	for _, r := range s.osv["n8n"][1:] {
		r["aliases"] = list{}
	}
	was := s.edition(t, &dockerVulns, nil, dayNumber(0))
	old := "n8n/" + record["id"].(string)
	if was.byID()[old].Code != "Y" || was.byID()["n8n/"+cve].ID != "" {
		t.Fatal("the hole should stand under its GitHub number")
	}
	for i, r := range s.osv["n8n"][1:] { // all at once, which is no loss
		r["aliases"] = list{fmt.Sprintf("CVE-2027-%d", 1000+i)}
	}
	record["aliases"] = list{cve}
	for day := 1; day < 3; day++ {
		was = s.edition(t, &dockerVulns, was, dayNumber(day))
		if r := was.byID()[old]; r.Code != "R" || r.Why != renumbered || was.byID()["n8n/"+cve].Code != "Y" {
			t.Errorf("day %d: %+v and %+v", day, r, was.byID()["n8n/"+cve])
		}
	}
}

func TestUnrepairedCorrectionsKeepAffectedVersions(t *testing.T) {
	for _, c := range readCorrections(correctionsTSV) {
		if _, doubt := splitDoubt(c.expected); doubt == "U!" && !holds(c.value, c.expected) {
			t.Errorf("%s: correction drops affected versions", c.id)
		}
	}
}

// TestDockerCorrections sets every state in both lists, and keeps the last answer during an outage.
func TestDockerCorrections(t *testing.T) {
	s := everything()
	hole := func(i int) string { return "gitlab/" + s.nvd[appNamed["gitlab"].NVDCPE][i]["id"].(string) }
	image := func(i int) string { return s.tags["n8nio/n8n"][i].Digest[len("sha256:"):][:32] }
	set := []correction{
		{dockerVulns.name, hole(0), "<1.0.1", "absent"}, {dockerVulns.name, hole(1), "U", "absent"}, {dockerVulns.name, hole(2), nothing, "absent"}, {dockerVulns.name, "gitlab/CVE-2020-1111", "1.2 >=3,<4", "absent"},
		{dockerFP.name, image(0), "n8n 7.7.7", "absent"}, {dockerFP.name, image(1), "U", "absent"}, {dockerFP.name, image(2), nothing, "absent"}, {dockerFP.name, hexOf(12345678), "U", "absent"},
	}
	want := map[string]string{
		hole(0): "K <1.0.1", hole(1): "- U@-", hole(2): "", hole(3): "- <=1.0.4", "gitlab/CVE-2020-1111": "- 1.2 >=3,<4",
		image(0): "n8n 7.7.7", image(1): "U", image(2): "", image(3): "n8n 1.0.3", hexOf(12345678): "U",
	}
	for _, k := range []*kind{&dockerVulns, &dockerFP} {
		s.small(t, k)
		plain := s.edition(t, k, nil, dayNumber(0))
		before := plain.byID()
		for i, c := range set {
			if r := before[c.id]; r.ID != "" {
				set[i].expected = r.B
				if k.dockerFP() {
					set[i].expected = r.A
				}
			}
		}
		corrections = set
		first := s.edition(t, k, plain, dayNumber(1))
		s.spoil = hides(map[bool]string{true: "n8n", false: "gitlab"}[k.dockerFP()])
		previous := first
		if k.dockerFP() {
			previous = plain
		}
		silent := s.edition(t, k, previous, dayNumber(2))
		s.spoil = nil
		for i, e := range []*Edition{first, silent, s.edition(t, k, first, dayNumber(2))} {
			says := map[string]string{}
			for _, l := range e.entries() {
				says[l.name] = l.says
			}
			for id, w := range want {
				if k.rowID.MatchString(id) && says[id] != w {
					t.Errorf("%s %d: %s is %q, want %q", k.name, i, id, says[id], w)
				}
			}
		}
		corrections = nil
	}
	if len(readCorrections(correctionsTSV)) < 3 {
		t.Error("the first corrections are missing")
	}
	valid := "docker-vulns\tgitlab/CVE-2020-1111\tU\twhy\tlink\tday"
	for _, line := range []string{
		valid, valid + "\tbad", valid + "\tabsent\n" + valid + "\tabsent",
		"docker-vulns\tgitlab/CVE-2020-1\tU\twhy\tlink", "risk\tCVE-2020-1111\tU\twhy\tlink\tday\tabsent", "docker-vulns\tnobody/CVE-2020-1111\tU\twhy\tlink\tday\tabsent",
		"docker-vulns\tgitlab/CVE-2020-1111\t>=1\twhy\tlink\tday\tabsent", "docker-vulns\tgitlab/CVE-2020-1111\tU\t\tlink\tday\tabsent", "docker-fingerprints\t" + hexOf(1) + "\t1.0\twhy\tlink\tday\tabsent",
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was read", line)
				}
			}()
			readCorrections([]byte(line + "\n"))
		}()
	}
}

// TestDockerCommands walks the way of the job: fetch, build, check and age, with
// their exit codes.
func TestDockerCommands(t *testing.T) {
	cpe := appNamed["gitlab"].NVDCPE
	s := everything()
	s.small(t, &dockerVulns)
	dir, n := t.TempDir(), 0
	command := func(now time.Time, args ...string) (code int, out string) {
		var b bytes.Buffer
		s.now, dockerVulns.web = now, newWeb(&http.Client{Transport: s}, nil)
		err := run(append([]string{args[0], "-list", "docker-vulns"}, args[1:]...), nil, now, &b)
		return exitCode(err), b.String() + fmt.Sprint(err)
	}
	day := func(now time.Time, last ...string) (code int, edition, out string) {
		n++
		edition = filepath.Join(dir, fmt.Sprint(n))
		code, out = command(now, append(append([]string{"fetch"}, last...), "-to", dir)...)
		if code != 0 {
			return code, edition, out
		}
		file := strings.Fields(out)[0]
		if code, out = command(now, append(append([]string{"build"}, last...), "-out", edition, file)...); code != 0 {
			return code, edition, out
		}
		code, out = command(now, append(append([]string{"check"}, last...), edition)...)
		return code, edition, out
	}
	at := func(n int) time.Time { return dayNumber(n).Add(time.Hour) }

	s.spoil = hides("gogs")
	if code, _, out := day(at(0), "-first"); code != 1 || !strings.Contains(out, "gogs is away") {
		t.Errorf("a first edition without gogs: %d %s", code, out)
	}
	s.spoil = nil
	code, first, out := day(at(0), "-first")
	if code != 0 {
		t.Fatal(code, out)
	}
	if code, _, _ := day(at(0), "-last", first); code != 5 {
		t.Errorf("the same day again: %d, want 5", code)
	}
	s.spoil = func(_ string, status *int, _ *answer) { *status = 500 }
	if code, _, _ := day(at(1), "-last", first); code != 3 {
		t.Errorf("no source at all: %d, want 3", code)
	}
	last := first
	for i := 1; i < 5; i++ {
		s.spoil = hides("gogs")
		if code, last, out = day(at(i), "-last", last); code != 0 || !strings.Contains(out, "gogs         2026-12-20, attacked 1, known 13, rejected 1, away: away\n") {
			t.Fatalf("gogs away on day %d: %d\n%s", i, code, out)
		}
		code, out = command(at(i), "age", filepath.Join(last, dockerVulns.listFile()))
		if want := map[bool]int{true: 4, false: 0}[i > 2]; code != want {
			t.Errorf("age on day %d: %d, want %d: %s", i, code, want, out)
		}
	}
	s.spoil = nil
	if code, last, out = day(at(5), "-last", last); code != 0 {
		t.Fatal(code, out)
	}
	attacked := s.nvd[cpe][0]["id"].(string)
	s.nvd[cpe][0] = nvdRecord(attacked, alone(product(cpe, v(0), "*", "*", "*")), alone(product(cpe, "9.9", "*", "*", "*")))
	if code, last, out = day(at(6), "-last", last); code != 6 || !strings.Contains(out, "gitlab/"+attacked+" (kept)") {
		t.Errorf("an attacked hole lost versions: %d %s", code, out)
	}
	corrections = []correction{{dockerVulns.name, "gitlab/" + attacked, "9.9", "1.0.0 9.9"}}
	code, reviewed, out := day(at(7), "-last", last)
	if code != 0 {
		t.Errorf("a person has looked: %d %s", code, out)
	}
	s.nvd[cpe][0] = nvdRecord(attacked, alone(product(cpe, "*", "*", "*", "*", "versionEndIncluding", "10.0")))
	if code, _, out = day(at(8), "-last", reviewed); code != 6 || !strings.Contains(out, "gitlab/"+attacked+" (changed)") {
		t.Fatal(code, out)
	}
	corrections = nil

	// An edition that was changed by hand does not follow from the last one.
	e, err := load(&dockerVulns, last)
	if err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(n *Edition){
		"a hole is gone": func(n *Edition) { n.Rows = n.Rows[1:] },
		"an attacked one is less": func(n *Edition) {
			i := slices.IndexFunc(n.Rows, func(r Row) bool { return r.A == "K" })
			n.Rows[i].B = "0.1"
		},
		"a date is older": func(n *Edition) { n.Parts["n8n"] = dayNumber(0) },
	} {
		n := *e
		n.Source, n.Rows, n.Parts, n.lines, n.packed = dayNumber(7), slices.Clone(e.Rows), maps.Clone(e.Parts), nil, nil
		change(&n)
		if v := (&verdict{}); compare(e, &n, v) == nil || !slices.Contains(v.rules, "memory") {
			t.Errorf("%s: it was let through", what)
		}
	}
}

// TestDockerFiles changes one line of a good list and its evidence at a time.
func TestDockerFiles(t *testing.T) {
	for _, k := range []*kind{&dockerVulns, &dockerFP} {
		s := everything()
		s.small(t, k)
		first := s.edition(t, k, nil, dayNumber(0))
		s.spoil = hides("gogs")
		e := s.edition(t, k, first, dayNumber(1))
		for _, c := range []struct {
			text  []byte
			write func(*Edition) []byte
		}{{e.list(), (*Edition).list}, {e.evidence(), (*Edition).evidence}} {
			if _, err := parse(k, c.text, c.write); err != nil {
				t.Fatal(err)
			}
			lines := strings.SplitAfter(string(c.text), "\n")
			for i, line := range lines[:min(80, len(lines)-1)] {
				for what, now := range map[string]string{
					"gone": "", "twice": line + line, "cut": line[:len(line)/2], "with more": strings.TrimSuffix(line, "\n") + "\tx\n",
				} {
					text := strings.Join(lines[:i], "") + now + strings.Join(lines[i+1:], "")
					if _, err := parse(k, []byte(text), c.write); err == nil && !freeText(line) {
						t.Errorf("%s, line %q %s was read", k.name, line, what)
					}
				}
			}
		}
		for _, pair := range [][2]string{{"part\tgogs\t2026-12-20", "part\tgogs\t2027-12-20"}, {"away\tgogs\taway", "away\tgogs\tfine"}, {"away\tgogs", "away\tnobody"}} {
			text := strings.Replace(string(e.evidence()), pair[0], pair[1], 1)
			if _, err := parse(k, []byte(text), (*Edition).evidence); err == nil {
				t.Errorf("%s: %q was read", k.name, pair[1])
			}
		}
	}
}

// freeText: nothing says how the notice and the program's own mark must look.
func freeText(line string) bool {
	return strings.HasPrefix(line, "notice") || strings.HasPrefix(line, "rules")
}

// TestDockerPoliteness looks at what is sent out, and at sources that lead us on.
func TestDockerPoliteness(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "made-up-github")
	s := everything()
	s.small(t, &dockerFP)
	for i := range 700 { // more releases than one day asks for
		s.tag("berriai/litellm", fmt.Sprintf("v2.0.%d", i), 200000+i, 300000+i)
	}
	s.size = 8
	for i := range 4 {
		s.tag("n8nio/n8n", fmt.Sprintf("2.0.%d", i), 400000+i, 500000+i)
	}
	last := s.edition(t, &dockerFP, nil, dayNumber(0))
	for _, r := range s.seen {
		token := r.Header.Get("Authorization")
		want := map[string]string{"api.github.com": "Bearer made-up-github", "ghcr.io": "Bearer made-up"}[r.URL.Host]
		if r.URL.Path == "/token" {
			want = ""
		}
		if r.Header.Get("User-Agent") != "risklist" || token != want {
			t.Fatalf("%s was sent %v", r.URL, r.Header)
		}
	}
	if slices.ContainsFunc(s.asked, func(q string) bool { return strings.HasSuffix(q, "/tags/9.9.9") }) {
		t.Error("it asked for a pre-release of Ray")
	}
	var covered []int
	for day := 1; day < 4; day++ {
		covered = append(covered, last.Covered["litellm"])
		last = s.edition(t, &dockerFP, last, dayNumber(day))
	}
	if !slices.Equal(covered, []int{320, 620, 705}) || last.Covered["litellm"] != 705 {
		t.Errorf("covered day after day: %v, then %d", covered, last.Covered["litellm"])
	}
	single := 0
	s.asked = nil
	s.fetched(t, &dockerFP, last, dayNumber(4))
	for _, q := range s.asked {
		if strings.Contains(q, "berriai/litellm/manifests/") {
			single++
		}
	}
	if single != recheck {
		t.Errorf("a day without news asks for %d single tags again, want %d", single, recheck)
	}

	for what, c := range map[string]struct {
		spoil func(string, *int, *answer)
		only  string // is away, nothing else
	}{
		"another host": {func(q string, _ *int, ans *answer) {
			if strings.HasPrefix(q, "GET https://hub.docker.com/v2/repositories/n8nio/n8n/tags?page_size") {
				ans.Body = bytes.ReplaceAll(ans.Body, []byte("https://hub.docker.com/"), []byte("https://hub.docker.com.example/"))
			}
		}, "n8n"},
		"another repository": {func(q string, _ *int, ans *answer) {
			if strings.HasPrefix(q, "GET https://hub.docker.com/v2/repositories/n8nio/n8n/tags?page_size") {
				ans.Body = bytes.ReplaceAll(ans.Body, []byte("n8nio/n8n/tags?"), []byte("n8nio/other/tags?"))
			}
		}, "n8n"},
		"in a circle": {func(q string, _ *int, ans *answer) {
			if strings.HasPrefix(q, "GET https://hub.docker.com/v2/repositories/n8nio/n8n/tags?page=2") {
				ans.Body = []byte(`{"count":9,"next":"https://hub.docker.com/v2/repositories/n8nio/n8n/tags?page=2","results":[{"name":"x"}]}`)
			}
		}, "n8n"},
		"without end": {func(q string, _ *int, ans *answer) {
			n := 0
			if _, err := fmt.Sscanf(q, "GET https://quay.io/api/v1/repository/argoproj/argocd/tag/?limit=100&page=%d", &n); err == nil {
				ans.Body = fmt.Appendf(nil, `{"page":%d,"has_additional":true,"tags":[{"name":"x"}]}`, n)
			}
		}, "argocd"},
		"too many questions": {func(q string, status *int, _ *answer) {
			if strings.Contains(q, "hub.docker.com") {
				*status = http.StatusTooManyRequests
			}
		}, ""},
	} {
		s.spoil, s.asked = c.spoil, nil
		_, away := s.fetched(t, &dockerFP, last, dayNumber(4))
		hub := 0
		for _, q := range s.asked {
			if strings.Contains(q, "hub.docker.com") {
				hub++
			}
			if !strings.Contains(q, "://hub.docker.com/v2/") && strings.Contains(q, "hub.docker.com") || strings.Contains(q, "other") {
				t.Errorf("%s: it followed to %s", what, q)
			}
		}
		if c.only != "" && !slices.Equal(away, []string{c.only}) || c.only == "" && (hub != 1 || slices.Contains(away, "argocd")) {
			t.Errorf("%s: away %v after %d questions to Docker Hub", what, away, hub)
		}
	}
	s.spoil = nil

	w := newWeb(&http.Client{Transport: moves{}}, map[string]time.Duration{"api.osv.dev": 40 * time.Millisecond})
	if _, err := w.ask(t.Context(), "GET https://api.osv.dev/away"); !errors.Is(err, errAway) {
		t.Errorf("a redirect to another host: %v", err)
	}
	began := time.Now()
	for range 3 {
		_, _ = w.ask(t.Context(), "GET https://api.osv.dev/here")
	}
	if took := time.Since(began); took < 120*time.Millisecond {
		t.Errorf("three questions with 40 ms between them took %v", took)
	}
	if politePace["services.nvd.nist.gov"] < 6*time.Second {
		t.Error("NVD allows five questions in 30 seconds")
	}
}

type moves struct{}

func (moves) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}
	if r.URL.Path == "/away" {
		resp.StatusCode = http.StatusFound
		resp.Header.Set("Location", "https://example.org/")
	}
	return resp, nil
}

// TestDockerTagPatterns: which tags run the app itself, and as which version.
func TestDockerTagPatterns(t *testing.T) {
	for text, want := range map[string]string{
		"library/tomcat:11.0.2-jdk21": "11.0.2", "library/tomcat:10.1.34-jre17-temurin-noble": "10.1.34", "library/tomcat:11.0.0-M26-jdk21": "",
		"n8nio/n8n:1.70.3-debian": "1.70.3", "n8nio/n8n:1.2.3.4": "", "langflowai/langflow:1.3.0-custom-fork": "", "langflowai/langflow:1.3.0-backend": "",
		"library/caddy:2.9.0-alpine": "2.9.0", "library/caddy:2.9.0-builder": "", "library/caddy:2.9.0-builder-alpine": "", "library/caddy:2.9.0-beta.3": "",
		"library/wordpress:6.7.1-php8.3-apache": "6.7.1", "library/wordpress:6.7.1-php8.3-fpm-alpine": "6.7.1", "library/wordpress:cli-2.11.0-php8.3": "", "library/wordpress:6.7.1-cli": "",
		"metabase/metabase:v0.58.24.1": "0.58.24.1", "metabase/metabase:v1.58.24": "", "jenkins/jenkins:2.596": "2.596", "jenkins/jenkins:2.580.3-lts-jdk21": "2.580.3", "jenkins/jenkins:2.596.1.4": "",
		"gitlab/gitlab-ce:17.7.0-ce.0": "17.7.0", "gitlab/gitlab-ce:17.7.0-rc1.ce.0": "", "library/nextcloud:30.0.4-fpm-alpine": "30.0.4", "library/drupal:10.4.1-beta2": "",
		"berriai/litellm:v1.115.1": "1.115.1", "berriai/litellm:main-v1.114.0-stable": "1.114.0", "rayproject/ray:2.61.0-py311-cpu": "2.61.0", "nobody/n8n:1.2.3": "", "n8nio/n8n:latest": "",
	} {
		if _, got := readTag(text); got != want {
			t.Errorf("%s is %q, want %q", text, got, want)
		}
	}
	for _, app := range dockerApps {
		if testVersion[app.Scheme] == nil {
			t.Errorf("%s has the unknown scheme %q", app.Name, app.Scheme)
		}
		for _, r := range app.Repos {
			// Evidence records a path and tag without the registry.
			if other := repoNamed[r.Repo]; other.app.Name != app.Name || other.Tags != r.Tags {
				t.Errorf("ambiguous evidence for %s", r.Repo)
			}
			if p := r.tags.String(); p[0] != '^' || p[len(p)-1] != '$' || r.tags.MatchString("1.2.3-builder") || r.tags.MatchString("1.2.3-worker") || r.tags.MatchString("v1.2.3-client") {
				t.Errorf("%s takes too many tags: %s", r.Repo, p)
			}
		}
	}
}

// TestDockerVersionRangeTable holds the program to the table that every reader of
// the list shares. A test version stands just before its release, and .post1 after.
func TestDockerVersionRangeTable(t *testing.T) {
	data, err := os.ReadFile("testdata/version-ranges.tsv")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range strings.Lines(string(data)) {
		f := strings.Split(strings.TrimSpace(line), "\t")
		if line[0] == '#' || f[3] == "invalid" && validRanges(f[2]) {
			continue // what is no version is no question for this list
		}
		n++
		got := "invalid"
		if s, ok := readSpan(f[2]); ok {
			version, _, _ := strings.Cut(f[1], "+")
			p := point{version, 0}
			if plain, test, ok := (&dockerApp{Scheme: f[0]}).bound(version); test && ok {
				p = point{plain, -1}
			} else if plain, _, post := strings.Cut(version, ".post"); post {
				p = point{plain, 1}
			}
			got = map[bool]string{true: "in", false: "out"}[s.has(p)]
		}
		if got != f[3] {
			t.Errorf("%s in %s is %s, want %s", f[1], f[2], got, f[3])
		}
	}
	if n < 45 {
		t.Errorf("only %d lines", n)
	}
}

// TestDockerBounds compares every range between test versions and releases with
// the order of the Go project, version by version.
func TestDockerBounds(t *testing.T) {
	app := &dockerApp{Scheme: "semver"}
	var all, releases []string
	for n := range 4 {
		all = append(all, v(n)+"-rc.1", v(n))
		releases = append(releases, v(n))
	}
	for _, from := range append([]string{"0", ""}, all...) {
		for _, to := range all {
			for _, after := range []bool{false, true} {
				for _, last := range []bool{false, true} {
					var want []int
					for n, x := range releases {
						lo, hi := 1, semver.Compare("v"+x, "v"+to)
						if from != "0" && from != "" {
							lo = semver.Compare("v"+x, "v"+from)
						}
						if (lo > 0 || lo == 0 && !after) && (hi < 0 || hi == 0 && last) {
							want = append(want, n)
						}
					}
					text, ok := app.between(from, after, to, last)
					switch {
					case !ok || text == "":
						if want != nil {
							t.Errorf("%q %v to %q %v: %q %v, but it holds %v", from, after, to, last, text, ok, want)
						}
					case !validRanges(text) || from != "" && !slices.Equal(numbersIn(t, text), want):
						t.Errorf("%q %v to %q %v: %q, want %v", from, after, to, last, text, want)
					}
				}
			}
		}
	}
	for from, to := range map[string]string{"1.0.2": "1.0.1", "1.0.x": "1.0.3", "1.0.1": "1.0.1"} {
		if text, ok := app.between(from, false, to, false); ok || text != "" {
			t.Errorf("%s to %s is %q", from, to, text)
		}
	}
	for _, text := range []string{"", ">=1", "<1.0 ", "2.0 1.0", "1.0 1.0", "<1,>=0", ">=2,<1", ">=0,<1", "U", "1.0 U", "what?"} {
		if validRanges(text) {
			t.Errorf("%q is taken for versions", text)
		}
	}
}

// TestDockerTestVersions: how each scheme writes a test version, and what is none.
func TestDockerTestVersions(t *testing.T) {
	for _, c := range []struct{ scheme, raw, plain, kind string }{
		{"pep440", "1.7rc5", "1.7", "test"}, {"pep440", "1.7.0.dev12", "1.7.0", "test"}, {"pep440", "1.7.0a1.dev3", "1.7.0", "test"}, {"pep440", "v1.7.0", "1.7.0", "finished"},
		{"pep440", "1.0.19.post1", "", ""}, {"pep440", "1.0+local", "", ""}, {"pep440", "1!2.0", "", ""},
		{"semver", "1.7-beta", "1.7", "test"}, {"semver", "11.0.0-M26", "11.0.0", "test"}, {"semver", "1.2.3-rc.1", "1.2.3", "test"}, {"semver", "2.0.0+incompatible", "2.0.0", "finished"},
		{"semver", "0.0.0-20200102030405-0123456789ab", "0.0.0", "test"}, {"semver", "1.2.4-0.20200102030405-0123456789ab", "1.2.4", "test"},
		{"semver", "1.2.3-ee", "", ""}, {"semver", "1.2.3-1", "", ""}, {"semver", "9.0.0M1", "9.0.0", "test"}, {"semver", "3.3.1a", "", ""}, {"semver", "4.0b7", "", ""}, {"semver", "", "", ""}, {"semver", "*", "", ""},
		{"numeric", "0.50.0-rc2", "0.50.0", "test"}, {"numeric", "6.0-beta_1", "6.0", "test"}, {"numeric", "2.596", "2.596", "finished"}, {"numeric", "2.596-sp1", "", ""},
	} {
		plain, test, ok := (&dockerApp{Scheme: c.scheme}).bound(c.raw)
		if kind := map[[2]bool]string{{true, true}: "test", {true, false}: "finished"}[[2]bool{ok, test}]; plain != c.plain || kind != c.kind {
			t.Errorf("%s %q: %q %q, want %q %q", c.scheme, c.raw, plain, kind, c.plain, c.kind)
		}
	}
}

// TestDockerHolds compares holds with counting, for random texts.
func TestDockerHolds(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	some := func() string {
		var parts []string
		for range 1 + r.IntN(3) {
			a := r.IntN(5)
			b := a + 1 + r.IntN(5)
			parts = append(parts, []string{v(a), "<" + v(b), "<=" + v(b), ">=" + v(a) + ",<" + v(b), ">" + v(a) + ",<=" + v(b)}[r.IntN(5)])
		}
		return joinParts(parts)
	}
	yes := 0
	for range 20000 {
		now, before := some(), some()
		has, want := numbersIn(t, now), true
		for _, n := range numbersIn(t, before) {
			want = want && slices.Contains(has, n)
		}
		got := holds(now, before)
		if got && !want || !got && want && holds(joinParts(append(strings.Fields(now), strings.Fields(before)...)), now) && strings.Join(strings.Fields(now), " ") == before {
			t.Fatalf("%q holds %q: %v, counted %v", now, before, got, want)
		}
		if got {
			yes++
		}
	}
	if yes < 2000 {
		t.Errorf("only %d yes", yes)
	}
	for _, c := range []struct {
		now, before string
		want        bool
	}{
		{">=1,<2 >=2,<3", ">=1,<3", true}, {">=1,<2 >2,<3", ">=1,<3", false}, {"<=2 >2,<3", "<3", true}, {"<2 2 >2,<3", "<3", true}, {"<1.0.0", "<1", true},
		{"1.1 1.2", ">=1.1,<=1.2", false}, {"<1.0.20", "1.0.19.post1", true}, {"<=1.0.19", "1.0.19.post1", false}, {"1.0.19.post1", "1.0.19.post1", true}, {"U", "1.0", false},
	} {
		if holds(c.now, c.before) != c.want {
			t.Errorf("%q holds %q: want %v", c.now, c.before, c.want)
		}
	}
}
