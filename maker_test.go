package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"strings"
	"testing"
)

func notice(id, pkg, affected, patch string) obj {
	return obj{"ghsa_id": id, "state": "published", "vulnerabilities": list{obj{"package": obj{"name": pkg}, "vulnerable_version_range": affected, "patched_versions": patch}}}
}

func TestMakerReleases(t *testing.T) {
	s := everything()
	for _, c := range []struct{ app, id, pkg, version, affected, patch string }{
		{"portainer", "GHSA-4hp9-chvp-3rxc", "github.com/portainer/portainer", "2.39.7", ">=2.31.0,<2.45.5", "2.45.5"},
		{"authentik", "GHSA-55mc-jpww-xm3p", "authentik", "2026.8.2", "<= 2026.8.6", "2026.8.7"},
		{"vaultwarden", "GHSA-69q9-v8p6-xvx3", "vaultwarden", "1.37.0", "<=1.37.3", "1.37.4"},
		{"jellyfin", "GHSA-mqq3-m779-w9qm", "jellyfin-web", "12.0", "<12.2", "12.2"},
		{"mattermost", "CVE-2026-115279", "Mattermost Server", "11.7.12", "11.7.x <= 11.7.14", ""},
		{"uptime-kuma", "GHSA-86ch-2247-gr56", "uptime-kuma", "2.5.8", ">=2.1.0,<=2.5.8", "2.5.9"},
		{"homeassistant", "GHSA-6456-4qg9-cqpj", "Home Assistant Core", "2026.7.0", "<2026.8.0", "2026.8.0"},
	} {
		rows, err := dockerVulns.readPart(c.app, firstDay, asker{ask: func(q string) (answer, error) {
			_, ans := s.answer(q)
			if strings.Contains(q, "security-advisories") {
				n := notice(c.id, c.pkg, c.affected, c.patch)
				if c.app == "jellyfin" && !strings.Contains(q, "jellyfin-web") {
					n = notice("GHSA-6828-c7cx-hvqm", "Jellyfin", "<12.0", "12.0")
				}
				ans.Body, _ = json.Marshal(list{n})
			} else if strings.Contains(q, "security_updates.json") {
				ans.Body, _ = json.Marshal(list{obj{"issue_id": "MMSA-2026-00781", "cve_id": c.id, "affected_versions": list{c.affected}, "platform": c.pkg}})
			}
			return ans, nil
		}})
		hit := false
		for _, row := range rows {
			if row.ID == c.app+"/"+c.id && row.Code == "Y" {
				hit = holds(row.B, c.version)
			}
		}
		if err != nil || !hit {
			t.Errorf("%s %s missed %s: %v", c.app, c.version, c.id, err)
		}
	}
	var o opinion
	o.makerRanges(appNamed["vaultwarden"], "vaultwarden", []string{"<1.35.8"}, "1.36.0")
	rows := map[string]Row{"vaultwarden/CVE-2026-47160": o.row("vaultwarden/CVE-2026-47160", "-")}
	if r := rows["vaultwarden/CVE-2026-47160"]; r.B != "<1.35.8 U<1.36.0" {
		t.Error("Vaultwarden repair boundary", r)
	}
}

func TestMakerIdentity(t *testing.T) {
	everything().small(t, &dockerVulns)
	app := appNamed["authentik"]
	const ghsa = "GHSA-55mc-jpww-xm3p"
	const cve = "CVE-2026-4321"
	for _, reverse := range []bool{false, true} {
		a, b := makerFinding(ghsa, "", "", ""), makerFinding(ghsa, cve, "", "")
		a.versions, b.versions = []string{"<2"}, []string{"<1"}
		if reverse {
			a, b = b, a
		}
		rows := together(app, []finding{a, b})
		if len(rows) != 2 {
			t.Fatal(rows)
		}
		for _, r := range rows {
			if r.ID == app.Name+"/"+cve && r.B == "<1 <2" || r.ID == app.Name+"/"+ghsa && r.Why == renumbered {
				continue
			}
			t.Error(r)
		}
	}
}

func TestMakerGrammar(t *testing.T) {
	app := appNamed["authentik"]
	for _, tc := range []struct{ raw, patch, want string }{
		{">= 3.0.0, < 3.4.19 || >= 3.5.0, < 3.5.13", "3.4.19, 3.5.13", ">=3.0.0,<3.4.19 >=3.5.0,<3.5.13"},
		{"<2, >1", "", ">1,<2"},
		{"v2", "", "2"},
		{"=1.0", "", "1.0"},
		{"<=1.37.3", "1.37.4", "<=1.37.3"},
		{"<1.35.8", "1.36.0", form},
		{"<=1.35.8", "1.35.8", form},
		{"<2 || >=3,<5", "2, 4", form},
		{"<1.0 || >=2.0", "", openEnded},
		{"<3, <2", "", form}, {">1, >=2, <3", "", form}, {"1, <2", "", form}, {"<2, 1", "", form},
		{"<1 ||", "", form}, {"7.1.0 - 7.1.4", "7.1.5", ">=7.1.0,<=7.1.4"},
		{"1.23.0 - 1.23.15", "1.23.16", ">=1.23.0,<=1.23.15"},
		{"1.23.0 - 1.23.15", "1.24.16", form},
		{"1.23.0 - 1.23.15", "1.23.17", form},
		{"1 - 2", "", form}, {"through 2", "", form}, {"<1.0 || typo", "", form}, {">=bad", "", form},
		{"<0.4.0-ci1", "", "<0.4.0"},
	} {
		var o opinion
		o.makerRanges(app, " Authentik ", []string{tc.raw}, tc.patch)
		r := o.row("x", "-")
		if r.B != tc.want && r.Why != tc.want {
			t.Errorf("%s patched %s: %+v", tc.raw, tc.patch, r)
		}
	}
}

func TestMakerPages(t *testing.T) {
	const feed = "goauthentik/authentik"
	var huge list
	for i := range 101 {
		huge = append(huge, notice(fmt.Sprintf("GHSA-1234-1234-%04d", i), "authentik", "<2", "2"))
	}
	n := notice("GHSA-55mc-jpww-xm3p", "authentik", "<2", "2")
	for _, tc := range []struct {
		body any
		link string
		good bool
	}{
		{huge, "", false}, {huge[:100], "", true}, {list{n}, "", true}, {list{n, n}, "", false}, {list{}, "", false}, {nil, "", false},
		{list{obj{"state": "published", "ghsa_id": "bad"}}, "", false},
		{list{obj{"state": "draft", "ghsa_id": n["ghsa_id"]}}, "", false},
		{list{obj{"state": "published", "ghsa_id": n["ghsa_id"], "cve_id": "bad"}}, "", false},
		{list{n}, `<https://elsewhere.invalid/>; rel="next"`, false},
		{list{n}, `broken; rel="next"`, false},
		{list{n}, `<https://api.github.com/repositories/123/security-advisories?after=a>; rel="next"`, true},
		{list{n}, `<https://api.github.com/repositories/bad/security-advisories?after=a>; rel="next"`, false},
		{list{n}, `<https://evil.example/repositories/123/security-advisories?after=a>; rel="next"`, false},
		{list{n}, `<?after=a>; rel="next"`, true},
	} {
		count := 0
		a := asker{ask: func(q string) (answer, error) {
			count++
			body, link := tc.body, tc.link
			if count > 1 {
				if !strings.HasSuffix(q, "?after=a") {
					t.Fatal(q)
				}
				body, link = list{notice("GHSA-hp5v-fgcf-jhrh", "authentik", "<3", "3")}, ""
			}
			data, _ := json.Marshal(body)
			return answer{Asked: q, Body: data, Link: link}, nil
		}}
		found, err := a.maker(appNamed["authentik"], feed)
		if (err == nil) != tc.good || tc.good && tc.link != "" && len(found) != 2 {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestMattermostUpdates(t *testing.T) {
	m := updateNotice{Issue: "MMSA-2026-00909", Platform: "Mattermost Server", Affected: []string{"12.1.x <= 12.1.1"}, Details: "Details on the security update will be posted here on January 17"}
	for _, want := range []string{form, ">=12.1.0,<=12.1.1", notTheApp} {
		f, err := m.read(appNamed["mattermost"], "2026-12-29")
		if err != nil {
			t.Fatal(err)
		}
		if r := f.row(f.ids[0], f.date); r.B != want && r.Why != want {
			t.Fatal(r)
		}
		if m.Details == "" {
			m.Platform = "Mattermost Mobile Apps"
		}
		m.Details = ""
	}
}

func TestMattermostPages(t *testing.T) {
	n := obj{"issue_id": "MMSA-2026-00909", "platform": "Mattermost Server", "affected_versions": list{"11.7.x <= 12.7.1"}}
	for _, bad := range []list{nil, {}, {n, n}, {obj{}}, {obj{"issue_id": "Issue Identifier", "platform": "Issue Platform"}}, {obj{"issue_id": strings.Repeat("X", 97)}}, {obj{"issue_id": "X", "cve_id": "bad"}}, {obj{"issue_id": "X,CVE-2021-37859", "cve_id": "CVE-2021-37860"}}} {
		a := asker{ask: func(string) (answer, error) { data, _ := json.Marshal(bad); return answer{Body: data}, nil }}
		if _, err := a.maker(appNamed["mattermost"], "mattermost"); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	m := updateNotice{Issue: "MMSA-2026-00909", Platform: "Mattermost Server", Affected: []string{"11.7.x <= 12.7.1"}}
	if f, err := m.read(appNamed["mattermost"], ""); err != nil || len(f.unclear) == 0 {
		t.Error("crossed release lines", f, err)
	}
}

func TestMakerMissingFields(t *testing.T) {
	for _, v := range []list{nil, {obj{"vulnerable_version_range": "<2"}}, {obj{"package": obj{"name": "authentik"}}}} {
		a := asker{ask: func(string) (answer, error) {
			data, _ := json.Marshal(list{obj{"ghsa_id": "GHSA-55mc-jpww-xm3p", "state": "published", "vulnerabilities": v}})
			return answer{Body: data}, nil
		}}
		f, err := a.maker(appNamed["authentik"], "goauthentik/authentik")
		if err != nil || len(f) != 1 || len(f[0].unclear) == 0 {
			t.Errorf("incomplete notice %+v: %+v %v", v, f, err)
		}
	}
}

func TestMakerAway(t *testing.T) {
	s := everything()
	s.small(t, &dockerVulns)
	before := s.edition(t, &dockerVulns, nil, dayNumber(0))
	for _, fragment := range []string{"jellyfin/jellyfin-web/security-advisories", "security_updates.json"} {
		s.spoil = func(q string, status *int, _ *answer) {
			if strings.Contains(q, fragment) {
				*status = 503
			}
		}
		day := s.edition(t, &dockerVulns, before, dayNumber(1))
		app := "jellyfin"
		if fragment == "security_updates.json" {
			app = "mattermost"
		}
		if len(day.Away) != 1 || day.Away[app] != notWhole || !day.Parts[app].Equal(before.Parts[app]) || !maps.Equal(day.rowsOf(app), before.rowsOf(app)) {
			t.Fatalf("%s: %v", fragment, day.Away)
		}
	}
}

func TestDoubt(t *testing.T) {
	for _, c := range []struct{ app, id, pkg, proof, raw, patch, want string }{
		{"grafana", "CVE-2021-39226", "Grafana snapshot service", "<7.5.11", "<= 8.1.5", "7.5.11, 8.1.6", "<7.5.11 <=8.1.5 U<8.1.6"},
		{"metabase", "CVE-2021-41277", "OSS and EE", "0.40.4", "x.40.0, x.40.1, x.40.2, x.40.3, x.40.4", "x.40.5, x.41", "0.40.4 U<0.41"},
		{"adminer", "CVE-2021-21311", "bundle with all drivers", "4.7.8", "4.0.0 to 4.7.8", "4.7.9", "4.7.8 U<4.7.9"},
		{"n8n", "CVE-2025-68949", "n8n", "", ">= 1.36.0", "2.2.0", "U<2.2.0"},
		{"nextcloud", "GHSA-273v-9h7x-p68v", "server", "", "<25.0.2, < 24.0.8, < 23.0.12", "25.0.2, 24.0.8, 23.0.12", "U<25.0.2"},
		{"nextcloud", "list", "server", "", "< 22.0.10, < 24.0.3", "24.0.3 || 22.0.10", "U<24.0.3"},
		{"litellm", "GHSA-5jmr-gcrj-2c9q", "litellm", "", "< 1.83.7-stable", ">= 1.83.7-stable", "U<1.83.7"},
		{"n8n", "rc", "n8n", "", ">1", "3.6.0-rc2,2.6.0-rc5", "U<3.6.0"},
		{"n8n", "gap", "n8n", "", ">=4.0.0 <4.3.3", "4.3.3", ">=4.0.0,<4.3.3"},
		{"n8n", "bad", "n8n", "", ">1", "2, bad", "U"},
		{"n8n", "empty", "n8n", "", ">1", "2||", "U"},
		{"metabase", "bare", "OSS and EE", "", "<57.1", "57.1,1.58.2", "<0.57.1"},
		{"n8n", "single", "n8n", "", ">=2,<=2", "", "2"},
	} {
		var o opinion
		if c.proof != "" {
			o.versions = []string{c.proof}
		}
		o.makerRanges(appNamed[c.app], c.pkg, []string{c.raw}, c.patch)
		if got := o.row(c.id, "-").public(&dockerVulns); got != " "+c.want {
			t.Errorf("%s got %q want %s", c.id, got, c.want)
		}
	}
}

func TestDoubtUnion(t *testing.T) {
	rng := rand.New(rand.NewPCG(17, 29))
	for range 500 {
		var o opinion
		var proof []string
		end := 0
		for range 12 {
			n := rng.IntN(9) + 1
			v := fmt.Sprint(n)
			switch rng.IntN(4) {
			case 0:
				o.join(opinion{unclear: []string{form}})
				end = 10
			case 1:
				o.makerRanges(appNamed["n8n"], "n8n", []string{">1"}, v)
				end = max(end, n)
			default:
				o.join(opinion{versions: []string{v}})
				proof = append(proof, v)
			}
			want := joinParts(proof)
			if end > 0 {
				want = strings.TrimSpace(want + " U")
				if end < 10 {
					want += fmt.Sprint("<", end)
				}
			}
			r := o.row("n8n/x", "-")
			if r.B != want {
				t.Fatalf("%v want %s", r, want)
			}
			if len(proof) > 0 && !strings.HasPrefix(r.followed(Row{ID: r.ID, Code: "U", B: "U", Why: form}, true, false).B, joinParts(proof)+" ") {
				t.Fatal("lost after unreadable", r)
			}
		}
	}
}

func TestMixedChecks(t *testing.T) {
	k := &dockerVulns
	id := "vaultwarden/CVE-2026-1000"
	for _, bad := range []string{" U", "U<", "U<=2", "U 1", "1 U U", "U<1-rc2", "1  U", "1 U<2 U<3@-"} {
		if k.validAnswer(id, bad) {
			t.Error("accepted", bad)
		}
	}
	old := Row{ID: id, A: "-", Code: "U", B: "1 U<2@-", Why: form, Date: "-"}
	if !old.validDocker(k, firstDay) {
		t.Fatal(old)
	}
	before := &Edition{kind: k, Rows: []Row{old}}
	if before.tally().known() != 1 || len(before.unclear(nil)) != 1 {
		t.Fatal("mixed row missing from counts")
	}
	for _, attack := range []bool{false, true} {
		next := old
		next.B = "2 U<3@-"
		if attack {
			next.A = "K"
		}
		after := &Edition{kind: k, Rows: []Row{next}}
		v := &verdict{}
		after.compareDocker(before, v)
		if v.err() == nil {
			t.Error("lost proof passed memory")
		}
		got := old.followed(next, true, attack)
		if got.B != "1 2 U<3@-" || (got.Why == kept) != attack {
			t.Error(got)
		}
	}
}

func TestEditionRepairs(t *testing.T) {
	for patch, want := range map[string]string{"1.62.3": "", "0.51.2,1.62.3": "0.51.2", "x.58.2,57.1": "0.58.2", "57.1": "0.57.1", "0.58.1,bad": ""} {
		var o opinion
		o.makerRanges(appNamed["metabase"], "OSS and EE", []string{"?"}, patch)
		if o.end != want || len(o.unclear) == 0 {
			t.Error(patch, o)
		}
	}
	for fixes, want := range map[string]string{`["v5.35.5","and v5.38.0"]`: "5.38.0", `["4.1.1 and 4.0.5"]`: "4.1.1", `["1","2-rc"]`: "", `["1",""]`: "", `["1",2]`: "", `"1"`: "", `[]`: ""} {
		var m updateNotice
		if err := json.Unmarshal([]byte(`{"fix_versions":`+fixes+`}`), &m); err != nil {
			t.Fatal(err)
		}
		m.Issue, m.Platform, m.Details = "MMSA-1", "Mattermost Server", "Details on the security update"
		m.Affected = []string{"<10"}
		m.Date = "2024-01-02"
		f, err := m.read(appNamed["mattermost"], "2026-12-29")
		if err != nil || f.published != "2024-01-02" || f.end != want || len(f.versions) != 0 || len(f.unclear) == 0 {
			t.Error(fixes, f, err)
		}
	}
}

func TestFirstPublication(t *testing.T) {
	s := everything()
	s.small(t, &dockerVulns)
	app := appNamed["n8n"]
	nvd, osv := s.nvd[app.NVDCPE][0], s.osv["n8n"][0]
	id := nvd["id"].(string)
	for _, tc := range []struct{ github, nvd, osv, want string }{
		{"2024-02-29T00:00:00Z", "2025-01-01", "2026-01-01", "2024-02-29"},
		{"2025-12-01", "2025-02-01T00:00:00.000", "2025-11-01", "2025-02-01"},
		{"2025-10-01", "2025-09-01", "2024-10-01T12:00:00Z", "2024-10-01"},
		{"2025-02-29", "0000-01-01", "2026-12-21", "-"},
	} {
		nvd["published"], osv["published"] = tc.nvd, tc.osv
		rows, err := dockerVulns.readPart(app.Name, firstDay, asker{ask: func(q string) (answer, error) {
			_, ans := s.answer(q)
			ans.Day = "2026-12-20"
			if strings.Contains(q, "security-advisories") {
				n := notice("GHSA-1111-2222-3333", "n8n", "?", "3")
				n["published_at"], n["cve_id"] = tc.github, id
				ans.Body, _ = json.Marshal(list{n})
			}
			return ans, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range rows {
			if r.ID == "n8n/"+id {
				found = r.hasProof() && strings.HasSuffix(r.B, " U<3@"+tc.want)
			}
			if r.Code != "U" && strings.Contains(r.B, "@") {
				t.Error(r)
			}
		}
		if !found {
			t.Fatal(tc, rows)
		}
	}
}

func TestPublicationMemory(t *testing.T) {
	const id = "n8n/CVE-2026-1000"
	k := &dockerVulns
	old := Row{ID: id, A: "-", Code: "U", B: "U@2025-02-01", Why: form, Date: "-"}
	before := &Edition{kind: k, Rows: []Row{old}}
	for _, day := range []string{"2024-12-31", "2025-02-01", "2026-02-01", "-", "gone"} {
		next := old
		next.B = "U@" + day
		e := &Edition{kind: k, today: map[string][]Row{}}
		if day != "gone" {
			e.today["n8n"] = []Row{next}
		}
		e.joinDocker(before)
		want := "2025-02-01"
		if day == "2024-12-31" {
			want = day
		}
		if got := e.byID()[id].B; got != "U@"+want {
			t.Error(day, got)
		}
		v := &verdict{}
		(&Edition{kind: k, Rows: []Row{next}}).compareDocker(before, v)
		if (v.err() == nil) != (day == want) {
			t.Error(day, v.err())
		}
	}
	for _, bad := range []string{"U", "U@", "U@-@-", "U@2025-02-29", "U@0000-01-01", "U@2026-12-21", "U@2026-01-01T12:00:00Z", "1@-", "U<1-rc@-"} {
		if k.validPublished(id, bad, firstDay) {
			t.Error(bad)
		}
	}
}

func TestChangedAnswer(t *testing.T) {
	id := "homeassistant/CVE-2026-91130"
	widened := "<2026.9.0"
	rows := map[string]Row{id: {ID: id, Code: "Y", B: widened}}
	dockerVulns.correct(rows, "homeassistant/")
	e := Edition{kind: &dockerVulns, Rows: []Row{rows[id]}}
	v := &verdict{}
	e.compareDocker(&Edition{}, v)
	if rows[id].B != widened || !strings.Contains(v.look, id) {
		t.Error(rows, v.look)
	}
}

func TestOpenGoModules(t *testing.T) {
	for _, v := range []struct{ app, path, start, want string }{
		{"argocd", "github.com/argoproj/argo-cd/v2", "2.10.0", ">=2.10.0,<3.0.0"},
		{"argocd", "github.com/argoproj/argo-cd/v3", "0", ">=3.0.0,<4.0.0"},
		{"caddy", "github.com/caddyserver/caddy/v2", "2.8.0", ">=2.8.0,<3.0.0"},
	} {
		app := appNamed[v.app]
		var maker, osv opinion
		maker.makerRanges(app, v.path, []string{">= " + v.start}, "")
		p := app.module(v.path)
		var a osvAffected
		raw, _ := json.Marshal(events("introduced", v.start))
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		floor, end := p.bounds()
		osv.affected(app, a, floor, end)
		for _, o := range []opinion{maker, osv} {
			if o.row("id", "-").B != v.want {
				t.Error(v, o)
			}
		}
	}
}

func TestMissingRepair(t *testing.T) {
	app := appNamed["n8n"]
	s := everything()
	for _, reviewed := range []bool{false, true} {
		for _, fixed := range []bool{false, true} {
			found, err := (asker{ask: func(q string) (answer, error) {
				_, a := s.answer(q)
				end := "last_affected"
				if fixed {
					end = "fixed"
				}
				r := osvRecord("GHSA-365g-vjw2-grx8", "CVE-2025-71380", app.OSV[0], events("introduced", "0", end, "1.114.4"))
				r["database_specific"] = obj{"github_reviewed": reviewed}
				a.Body, _ = json.Marshal(obj{"vulns": list{r}})
				return a, nil
			}}).osv(app, app.OSV[0])
			if err != nil || len(found) != 1 || found[0].unrepaired != (reviewed && !fixed) {
				t.Fatal(reviewed, fixed, found, err)
			}
		}
	}
	for _, patch := range []string{"", "  ", "2.5.14"} {
		a := asker{ask: func(string) (answer, error) {
			raw, _ := json.Marshal(list{notice("GHSA-qjxc-h5jf-c7rj", "uptime-kuma", "*", patch)})
			return answer{Body: raw}, nil
		}}
		found, err := a.maker(appNamed["uptime-kuma"], "louislam/uptime-kuma")
		want := "U!"
		if strings.TrimSpace(patch) != "" {
			want = "U<" + patch
		}
		if err != nil || len(found) != 1 || found[0].row("id", "-").B != want {
			t.Fatal(patch, found, err)
		}
	}
	old := Row{ID: "n8n/CVE-2025-71380", Code: "U", B: "<=1.114.4 U!@2025-10-08"}
	if r := old.followed(Row{}, false, false); r.B != old.B {
		t.Fatal(r)
	}
}
