package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type (
	obj  = map[string]any
	list = []any
)

// publishers plays all of them. It answers at the real addresses, in small pages.
type publishers struct {
	osv  map[string][]obj // records by package
	nvd  map[string][]obj // records by product name
	kev  []string         // attacked holes
	now  time.Time
	size int                 // of a page
	tags map[string][]hubTag // by repository
	// spoil may change an answer, or its status.
	spoil func(question string, status *int, ans *answer)
	asked []string
	seen  []*http.Request
}

func hexOf(n int) string    { return fmt.Sprintf("%032x", n) }
func digestOf(n int) string { return "sha256:" + hexOf(n) + strings.Repeat("0", 32) }

func page[T any](all []T, from, size int) []T {
	return all[min(from, len(all)):min(from+size, len(all))]
}

func (s *publishers) answer(question string) (status int, ans answer) {
	ans = answer{Asked: question}
	method, rest, _ := strings.Cut(question, " ")
	address, body, _ := strings.Cut(rest, " ")
	u, _ := url.Parse(address)
	q := u.Query()
	number := func(name string, otherwise int) int {
		if n, err := strconv.Atoi(q.Get(name)); err == nil {
			return n
		}
		return otherwise
	}
	reply := func(v any) (int, answer) {
		ans.Body, _ = json.Marshal(v)
		return http.StatusOK, ans
	}
	repo, rest := "", ""
	for name := range s.tags {
		for _, before := range []string{"/v2/repositories/", "/api/v1/repository/", "/v2/"} {
			if after, ok := strings.CutPrefix(u.Path, before+name+"/"); ok {
				repo, rest = name, after
			}
		}
	}
	tags := s.tags[repo]
	size := s.size
	switch {
	case method+" "+address == kevAddress:
		all := list{}
		for _, id := range s.kev {
			all = append(all, obj{"cveID": id})
		}
		return reply(obj{"count": len(all), "vulnerabilities": all})
	case u.Host == "api.osv.dev" && method == "POST":
		var q struct {
			Package osvPkg
			Token   string `json:"page_token"`
		}
		_ = json.Unmarshal([]byte(body), &q)
		from, _ := strconv.Atoi(q.Token)
		all := s.osv[q.Package.Name]
		it := obj{"vulns": page(all, from, size)}
		if from+size < len(all) {
			it["next_page_token"] = strconv.Itoa(from + size)
		}
		return reply(it)
	case u.Host == "services.nvd.nist.gov":
		all := s.nvd[q.Get("virtualMatchString")]
		holes := list{}
		for _, v := range page(all, number("startIndex", 0), size) {
			holes = append(holes, obj{"cve": v})
		}
		return reply(obj{"startIndex": number("startIndex", 0), "totalResults": len(all), "timestamp": s.now.Format("2006-01-02T15:04:05.000"), "vulnerabilities": holes})
	case u.Host == "ghcr.io" && u.Path == "/token":
		return reply(obj{"token": "made-up"})
	case strings.HasSuffix(u.Path, "/security-advisories"):
		n := notice("GHSA-1234-5678-aaaa", "other", "<1", "1")
		n["withdrawn_at"] = "2026-01-01"
		return reply(list{n})
	case u.Host == "securityupdates.mattermost.com":
		return reply(list{obj{"issue_id": "MMSA-2026-1111", "platform": "Mattermost Desktop App"}})
	case u.Host == "api.github.com":
		all := list{}
		for _, t := range s.tags["rayproject/ray"] {
			all = append(all, obj{"tag_name": "ray-" + t.Name})
		}
		return reply(append(all, obj{"tag_name": "ray-9.9.9", "prerelease": true}))
	case repo == "":
	case u.Host == "hub.docker.com" && rest == "tags":
		n := number("page", 1)
		it := obj{"count": len(tags), "results": page(tags, (n-1)*size, size), "next": nil}
		if n*size < len(tags) {
			it["next"] = fmt.Sprintf("https://hub.docker.com%s?page=%d", u.Path, n+1)
		}
		return reply(it)
	case u.Host == "quay.io":
		n, all := number("page", 1), list{}
		for _, t := range page(tags, (n-1)*size, size) {
			children := obj{}
			for _, i := range t.Images {
				children[i.Digest] = true
			}
			all = append(all, obj{"name": t.Name, "manifest_digest": t.Digest, "child_manifests_presence": children})
		}
		return reply(obj{"page": n, "has_additional": n*size < len(tags), "tags": all})
	case u.Host == "ghcr.io" && rest == "tags/list":
		from, names := number("last", 0), []string{}
		for _, t := range page(tags, from, size) {
			names = append(names, t.Name)
		}
		if from+size < len(tags) {
			ans.Link = fmt.Sprintf(`<%s?last=%d&n=1000>; rel="next"`, u.Path, from+size)
		}
		return reply(obj{"name": repo, "tags": names})
	default: // a single tag
		for _, t := range tags {
			if strings.HasSuffix(rest, "/"+t.Name) && u.Host == "ghcr.io" {
				children := list{}
				for _, i := range t.Images {
					children = append(children, obj{"digest": i.Digest, "platform": obj{"os": i.OS, "architecture": i.Architecture}})
				}
				ans.Digest = t.Digest
				return reply(obj{"manifests": children})
			} else if strings.HasSuffix(rest, "/"+t.Name) {
				return reply(t)
			}
		}
	}
	return http.StatusNotFound, ans
}

func (s *publishers) RoundTrip(req *http.Request) (*http.Response, error) {
	question := req.Method + " " + req.URL.String()
	if body, _ := io.ReadAll(req.Body); len(body) > 0 {
		question += " " + string(body)
	}
	s.asked, s.seen = append(s.asked, question), append(s.seen, req)
	status, ans := s.answer(question)
	if s.spoil != nil {
		s.spoil(question, &status, &ans)
	}
	resp := &http.Response{StatusCode: status, Status: http.StatusText(status), Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(ans.Body)), Request: req}
	resp.Header.Set("Link", ans.Link)
	resp.Header.Set("Docker-Content-Digest", ans.Digest)
	return resp, nil
}

func osvRecord(id, cve string, p osvPkg, affected ...obj) obj {
	all := list{}
	p.Before = ""
	for _, a := range affected {
		a["package"] = p
		all = append(all, a)
	}
	return obj{"id": id, "aliases": list{cve}, "modified": "2026-01-02T03:04:05Z", "affected": all}
}

// events is a range as OSV writes it, such as introduced, 0, fixed, 1.0.3.
func events(words ...string) obj {
	all := list{}
	for i := 0; i < len(words); i += 2 {
		all = append(all, obj{words[i]: words[i+1]})
	}
	return obj{"ranges": list{obj{"type": "SEMVER", "events": all}}}
}

func nvdRecord(cve string, configurations ...any) obj {
	return obj{"id": cve, "vulnStatus": "Analyzed", "lastModified": "2026-01-02T03:04:05.678", "configurations": configurations}
}

// product is an entry of NVD about a product: its parts from the version on, and
// fields such as versionEndExcluding.
func product(name, version, update, edition, target string, fields ...string) obj {
	m := obj{"vulnerable": true, "criteria": strings.Join([]string{name, version, update, "*", "*", edition, target, "*", "*"}, ":")}
	for i := 0; i < len(fields); i += 2 {
		m[fields[i]] = fields[i+1]
	}
	return m
}

func anyOf(matches ...any) obj { return obj{"operator": "OR", "cpeMatch": matches} }
func alone(m any) obj          { return obj{"nodes": list{anyOf(m)}} }

// everything makes publishers who know something of every app in the table: for
// each source four holes of its own and one that all of them know. Each image
// has a fingerprint for the tag and one for a computer.
func everything() *publishers {
	s := &publishers{now: firstDay, size: 3, osv: map[string][]obj{}, nvd: map[string][]obj{}, tags: map[string][]hubTag{}, kev: []string{"CVE-2026-9999"}}
	n := 0
	number := func() string { n++; return fmt.Sprintf("CVE-2026-%d", 10000+n) }
	for i, app := range dockerApps {
		shared := fmt.Sprintf("CVE-2025-%d", 1000+i)
		s.kev = append(s.kev, shared)
		for j, p := range app.OSV {
			for h := range 5 {
				cve := shared
				if h > 0 {
					cve = number()
				}
				s.osv[p.Name] = append(s.osv[p.Name], osvRecord(fmt.Sprintf("GHSA-%d-%d-%d", i, j, h), cve, p, events("introduced", "0", "fixed", fmt.Sprintf("1.0.%d", h+2))))
			}
		}
		for _, name := range append([]string{app.NVDCPE}, app.NVDExtraCPEs...) {
			for h := range 5 {
				cve := shared
				if h > 0 {
					cve = number()
				}
				s.nvd[name] = append(s.nvd[name], nvdRecord(cve, alone(product(name, "*", "*", "*", "*", "versionEndIncluding", fmt.Sprintf("1.0.%d", h+1)))))
			}
		}
		for _, r := range app.Repos {
			for v := range 5 {
				n++
				s.tag(r.Repo, tagOf(app.Name, v), n*2, n*2+1)
			}
			s.tag(r.Repo, "latest", n*2, n*2+1)
		}
	}
	return s
}

func tagOf(app string, v int) string {
	switch app {
	case "plex":
		return fmt.Sprintf("1.43.3.%d-07dfddaeb", v)
	case "jellyfin":
		return fmt.Sprintf("10.11.%d", v)
	case "metabase":
		return fmt.Sprintf("v0.0.%d", v)
	case "litellm", "mlflow", "open-webui", "argocd":
		return fmt.Sprintf("v1.0.%d", v)
	case "gitlab":
		return fmt.Sprintf("1.0.%d-ce.0", v)
	}
	return fmt.Sprintf("1.0.%d", v)
}

func (s *publishers) tag(repo, name string, digest, image int) {
	t := hubTag{Name: name, Digest: digestOf(digest)}
	t.Images = append(t.Images, struct{ OS, Architecture, Digest string }{"linux", "arm64", digestOf(image)})
	s.tags[repo] = append(s.tags[repo], t)
}

var firstDay = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func dayNumber(n int) time.Time { return firstDay.AddDate(0, 0, n) }

// small lowers the numbers that only a full list reaches, takes the reviewed
// corrections away, and gives the kind these publishers.
func (s *publishers) small(t *testing.T, k *kind, fixed ...correction) {
	before, lines := *k, corrections
	k.known, k.web, corrections = 1, newWeb(&http.Client{Transport: s}, nil), fixed
	t.Cleanup(func() { *k, corrections = before, lines })
}

// fetched is the archive of a day, and the parts that did not come whole.
func (s *publishers) fetched(t *testing.T, k *kind, last *Edition, day time.Time) (path string, away []string) {
	t.Helper()
	var out bytes.Buffer
	s.now, k.web = day, newWeb(&http.Client{Transport: s}, nil) // each day is a new run
	path, err := k.fetchDocker(t.Context(), last, t.TempDir(), day.Add(time.Hour), &out)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(out.String()) {
		part, _, _ := strings.Cut(line, " ")
		away = append(away, part)
	}
	return path, away
}

// built makes the edition of an archive, saves it and reads it back.
func built(t *testing.T, k *kind, last *Edition, path string) *Edition {
	t.Helper()
	e, err := readRelease(k, path)
	if err != nil {
		t.Fatal(err)
	}
	if last != nil {
		e.remember(last)
	}
	dir := filepath.Join(t.TempDir(), "edition")
	if err := errors.Join(compare(last, e, &verdict{}), e.save(dir)); err != nil {
		t.Fatal(err)
	}
	if e, err = load(k, dir); err != nil {
		t.Fatal(err)
	}
	return e
}

func (s *publishers) edition(t *testing.T, k *kind, last *Edition, day time.Time) *Edition {
	t.Helper()
	path, _ := s.fetched(t, k, last, day)
	return built(t, k, last, path)
}

// rowsOf returns the rows of one part, without the marks that belong to kev.
func (e *Edition) rowsOf(part string) map[string]Row {
	rows := map[string]Row{}
	for _, r := range e.Rows {
		app, _, _ := strings.Cut(r.ID, "/")
		if e.kind.dockerFP() {
			repo, _, _ := strings.Cut(r.B, ":")
			app = repoNamed[repo].app.Name
		}
		mark := r.A
		if e.kind.dockerVulns() {
			r.A = nothing
		}
		if app == part {
			rows[r.ID] = r
		} else if part == kev && mark == "K" {
			rows[r.ID] = Row{ID: r.ID}
		}
	}
	return rows
}

// judge asks what must hold for a part, whatever happened to a day: it is as if
// nothing had happened, or it is as it was, with its old date and the word away.
func judge(t *testing.T, what, part string, was, clean, got *Edition, hurt bool) {
	t.Helper()
	switch rows := got.rowsOf(part); {
	case got.Away[part] == "" && got.Parts[part].Equal(clean.Source) && maps.Equal(rows, clean.rowsOf(part)):
	case !hurt:
		t.Errorf("%s: %s was touched: away %q, %d rows, %d without the damage", what, part, got.Away[part], len(rows), len(clean.rowsOf(part)))
	case got.Away[part] == notWhole && got.Parts[part].Equal(was.Parts[part]) && maps.Equal(rows, was.rowsOf(part)):
	case got.Away[part] == "" && got.kind.dockerFP():
		// A single tag that did not come is only not covered.
		for id, r := range was.rowsOf(part) {
			if rows[id] != r {
				t.Errorf("%s: %s lost %v", what, part, r)
			}
		}
		for id, r := range rows {
			if clean.rowsOf(part)[id] != r {
				t.Errorf("%s: %s made %v up", what, part, r)
			}
		}
		if got.Covered[part] >= clean.Covered[part] {
			t.Errorf("%s: %s hides that a tag is missing", what, part)
		}
	default:
		t.Errorf("%s: %s is away %q since %s with %d rows. It had %d on %s and would have %d now", what, part, got.Away[part],
			got.Parts[part].Format(time.DateOnly), len(rows), len(was.rowsOf(part)), was.Parts[part].Format(time.DateOnly), len(clean.rowsOf(part)))
	}
}

// grown is what the publishers know a day later: one more of everything.
func (s *publishers) grown() *publishers {
	n := 50000
	for name, all := range s.osv {
		n++
		p := all[0]["affected"].(list)[0].(obj)["package"].(osvPkg)
		s.osv[name] = append(all, osvRecord(fmt.Sprintf("GHSA-new-%d", n), fmt.Sprintf("CVE-2026-%d", n), p, events("introduced", "0", "last_affected", "1.0.7")))
	}
	for name, all := range s.nvd {
		n++
		s.nvd[name] = append(all, nvdRecord(fmt.Sprintf("CVE-2026-%d", n), alone(product(name, "1.0.7", "*", "*", "*"))))
	}
	for repo := range s.tags {
		n++
		s.tag(repo, tagOf(repoNamed[repo].app.Name, 7), n*2, n*2+1)
	}
	return s
}

func member(t *testing.T, z *zip.Writer, name string, data []byte) {
	w, err := z.Create(name)
	if err == nil {
		_, err = w.Write(data)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// cutShort takes the last element out of the first list that body holds.
func cutShort(body []byte) []byte {
	var it obj
	if json.Unmarshal(body, &it) != nil {
		return []byte("[]")
	}
	for _, name := range []string{"vulns", "vulnerabilities", "results", "tags"} {
		if all, ok := it[name].(list); ok && len(all) > 0 {
			it[name] = all[:len(all)-1]
		}
	}
	out, _ := json.Marshal(it)
	return out
}

// TestDockerDamage hurts one answer of a whole day in every way, in the archive
// and on its way here.
func TestDockerDamage(t *testing.T) {
	for _, k := range []*kind{&dockerVulns, &dockerFP} {
		s := everything()
		s.small(t, k)
		was := s.edition(t, k, nil, dayNumber(0))
		s.grown()
		path, away := s.fetched(t, k, was, dayNumber(1))
		clean := built(t, k, was, path)
		if len(away)+len(was.Away)+len(clean.Away) > 0 || len(clean.Rows) <= len(was.Rows) {
			t.Fatalf("the whole day is not whole: %v %v", away, clean.Away)
		}
		z, err := zip.OpenReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = z.Close() }()
		var names []string
		data := map[string][]byte{}
		for _, f := range z.File {
			in, _ := f.Open()
			names = append(names, f.Name)
			data[f.Name], _ = io.ReadAll(in)
			_ = in.Close()
		}
		random := rand.New(rand.NewPCG(1, 2))
		ways := []string{"taken away", "cut", "short", "another day", "yesterday's question", "empty", "null", "doubled", "in another part"}
		for i := range 6 * len(ways) {
			way, name := ways[i%len(ways)], names[random.IntN(len(names))]
			part, _, _ := strings.Cut(name, "/")
			var ans answer
			_ = json.Unmarshal(data[name], &ans)
			if way == "short" && strings.Contains(ans.Asked, "osv.dev") || way == "short" && strings.Contains(ans.Asked, "quay.io") {
				continue // DESIGN.md, "Accepted": nothing says how many there are
			}
			hurt := map[string]bool{part: true}
			path := filepath.Join(t.TempDir(), filepath.Base(path))
			f, _ := os.Create(path)
			w := zip.NewWriter(f)
			for _, n := range names {
				if n != name {
					member(t, w, n, data[n])
				}
			}
			again := func(change func()) {
				change()
				raw, _ := json.Marshal(ans)
				member(t, w, name, raw)
			}
			switch way {
			case "cut":
				member(t, w, name, data[name][:len(data[name])/2])
			case "short":
				again(func() { ans.Body = cutShort(ans.Body) })
			case "another day":
				again(func() { ans.Day = "2026-12-20" })
			case "yesterday's question":
				again(func() { ans.Asked += "0" })
			case "empty":
				again(func() { ans.Body = []byte("{}") })
			case "null":
				again(func() { ans.Body = []byte("null") })
			case "doubled":
				member(t, w, name, data[name])
				member(t, w, part+"/9999.json", data[name])
			case "in another part":
				other := part
				for other == part {
					other = k.parts()[random.IntN(len(k.parts()))]
				}
				member(t, w, other+"/9999.json", data[name])
				hurt[other] = true
			}
			if err := errors.Join(w.Close(), f.Close()); err != nil {
				t.Fatal(err)
			}
			got := built(t, k, was, path)
			for _, p := range k.parts() {
				judge(t, name+" "+way, p, was, clean, got, hurt[p])
				if hurt[p] && got.Away[p] == "" && way != "taken away" && way != "short" && way != "empty" && (way != "in another part" || p != part) {
					t.Errorf("%s %s: nobody saw it in %s", name, way, p)
				}
			}
		}

		// The same on the way: fetch and build must judge alike.
		s.asked = nil
		s.fetched(t, k, was, dayNumber(1))
		asked := s.asked
		partOf := func(question string) (part string) {
			for name, raw := range data {
				var ans answer
				if _ = json.Unmarshal(raw, &ans); ans.Asked == question {
					part, _, _ = strings.Cut(name, "/")
				}
			}
			return part
		}
		faults := map[string]func(*int, *answer){
			"500":       func(status *int, _ *answer) { *status = 500 },
			"404":       func(status *int, _ *answer) { *status = 404 },
			"cut":       func(_ *int, ans *answer) { ans.Body = ans.Body[:len(ans.Body)-1] },
			"nothing":   func(_ *int, ans *answer) { ans.Body = nil },
			"empty":     func(_ *int, ans *answer) { ans.Body = []byte("{}") },
			"too short": func(_ *int, ans *answer) { ans.Body = cutShort(ans.Body) },
			"429":       func(status *int, _ *answer) { *status = 429 },
		}
		for i, way := range slices.Repeat(slices.Sorted(maps.Keys(faults)), 6) {
			victim := asked[random.IntN(len(asked))]
			part := partOf(victim)
			if part == "" || way == "too short" && (strings.Contains(victim, "osv.dev") || strings.Contains(victim, "quay.io")) {
				continue
			}
			s.spoil = func(question string, status *int, ans *answer) {
				if question == victim {
					faults[way](status, ans)
				}
			}
			path, away := s.fetched(t, k, was, dayNumber(1))
			got := built(t, k, was, path)
			if !slices.Equal(away, slices.DeleteFunc(slices.Sorted(maps.Keys(got.Away)), func(p string) bool { return got.Away[p] != notWhole })) {
				slices.Sort(away)
				if !slices.Equal(away, slices.Sorted(maps.Keys(got.Away))) {
					t.Errorf("%d %s %s: fetch says %v is away, build says %v", i, victim, way, away, got.Away)
				}
			}
			for _, p := range k.parts() {
				judge(t, victim+" "+way, p, was, clean, got, p == part || way == "429")
			}
		}
		s.spoil = nil
	}
}

// says is what a made-up statement means: the numbers N of the versions 1.0.N
// that are affected, or a word.
type says struct {
	versions []int
	word     string
}

func upTo(from, to int) (all []int) {
	for n := from; n < to; n++ {
		all = append(all, n)
	}
	return all
}

const finished = 12 // ranges begin and end below 1.0.12

func v(n int) string { return fmt.Sprintf("1.0.%d", n) }

// fromOSV makes a statement of an advisory up, and says what it means.
func fromOSV(r *rand.Rand, p osvPkg) (obj, says) {
	a := r.IntN(finished - 2)
	b := a + 1 + r.IntN(finished-a-1)
	switch r.IntN(9) {
	case 0:
		return obj{"versions": list{v(a), v(b)}}, says{versions: []int{a, b}}
	case 1:
		return events("introduced", "0", "fixed", v(b)), says{versions: upTo(0, b)}
	case 2:
		return events("introduced", v(a), "last_affected", v(b)), says{versions: upTo(a, b+1)}
	case 3:
		return events("introduced", v(a), "fixed", v(b), "introduced", v(b+1), "fixed", v(b+2)), says{versions: append(upTo(a, b), upTo(b+1, b+2)...)}
	case 4:
		if p.Ecosystem == "Go" && modulePath.MatchString(p.Name) {
			return events("introduced", "0"), says{word: "later-major"}
		}
		if p.Before != "" { // no version comes after these
			return events("introduced", v(a)), says{versions: upTo(a, finished+2)}
		}
		return events("introduced", v(a)), says{word: openEnded}
	case 5:
		if p.Ecosystem == "Go" && modulePath.MatchString(p.Name) {
			return events("introduced", v(a), "fixed", v(b), "introduced", v(b+1)), says{versions: upTo(a, b), word: "later-major"}
		}
		if p.Before != "" {
			return events("introduced", v(a), "fixed", v(b), "introduced", v(b+1)), says{versions: append(upTo(a, b), upTo(b+1, finished+2)...)}
		}
		return events("introduced", v(a), "fixed", v(b), "introduced", v(b+1)), says{versions: upTo(a, b), word: openEnded}
	case 6:
		return obj{"versions": list{v(a) + "-rc1", v(a) + "-beta2"}}, says{word: testOnly}
	case 7:
		return events("introduced", v(a), "fixed", "what?"), says{word: form}
	}
	return obj{"ranges": list{obj{"type": "GIT", "events": list{obj{"introduced": "0"}}}}}, says{word: form}
}

// fromNVD does the same for an entry of NVD.
func fromNVD(r *rand.Rand, app dockerApp, name string) (obj, says) {
	a := r.IntN(finished - 2)
	b := a + 1 + r.IntN(finished-a-1)
	system := func(vulnerable bool, names ...string) obj {
		all := list{}
		for _, n := range names {
			all = append(all, obj{"vulnerable": vulnerable, "criteria": "cpe:2.3:" + n + ":-:*:*:*:*:*:*:*"})
		}
		return anyOf(all...)
	}
	plain := product(name, "*", "*", "*", "*", "versionStartIncluding", v(a), "versionEndExcluding", v(b))
	means := says{versions: upTo(a, b)}
	with := func(other obj) obj { return obj{"operator": "AND", "nodes": list{anyOf(plain), other}} }
	switch r.IntN(21) {
	case 0:
		return alone(product(name, v(a), "*", "*", "*")), says{versions: []int{a}}
	case 1:
		return alone(product(name, "*", "*", "*", "*", "versionStartExcluding", v(a), "versionEndIncluding", v(b))), says{versions: upTo(a+1, b+1)}
	case 2:
		return alone(product(name, "*", "*", "*", "*", "versionStartIncluding", v(a))), says{word: openEnded}
	case 3:
		return alone(product(name, "-", "*", "*", "*")), says{word: openEnded}
	case 4:
		return alone(product(name, v(a), "rc1", "*", "*")), says{word: testOnly}
	case 5:
		return alone(product(name, v(a), "sp1", "*", "*")), says{word: form}
	case 6:
		return alone(product(name, v(a), "*", "never-heard-of", "*")), says{word: form}
	case 7:
		return alone(product(name, v(a), "*", "*", "never-heard-of")), says{word: form}
	case 8:
		return with(system(false, "o:linux:linux_kernel", "o:microsoft:windows")), means
	case 9:
		return with(system(false, "o:microsoft:windows", "o:microsoft:windows_10")), says{word: onlyWin}
	case 10:
		return with(system(true, "o:microsoft:windows")), says{word: form}
	case 11:
		return with(system(false, "o:linux:linux_kernel", []string{"h:cisco:router", "a:other:thing"}[r.IntN(2)])), says{word: form}
	case 12:
		plain["vulnerable"] = false
		return obj{"operator": "AND", "nodes": list{system(true, "a:other:thing"), anyOf(plain)}}, says{word: notTheApp}
	case 13:
		return obj{"nodes": list{obj{"operator": "OR", "negate": true, "cpeMatch": list{plain}}}}, says{word: form}
	case 14:
		if len(app.NVDOtherEditions) > 0 {
			return alone(product(name, v(a), "*", app.NVDOtherEditions[0], "*")), says{word: otherEd}
		}
	case 15:
		if len(app.NVDOtherTargetSW) > 0 {
			return alone(product(name, v(a), "*", "*", app.NVDOtherTargetSW[0])), says{word: notTheApp}
		}
	case 17: // words that the table knows as this image
		if len(app.NVDEditions) > 0 {
			return alone(product(name, v(a), "*", app.NVDEditions[0], "*")), says{versions: []int{a}}
		}
	case 18:
		if len(app.NVDTargetSW) > 0 {
			return alone(product(name, v(a), "*", "*", app.NVDTargetSW[0])), says{versions: []int{a}}
		}
	case 19:
		return with(system(false, "o:*:*")), means
	case 20:
		return alone(product(name, v(a), "stable", "*", "*")), says{versions: []int{a}}
	case 16: // where older entries keep the edition
		if len(app.NVDOtherEditions) > 0 {
			m := product(name, v(a), "*", "*", "*")
			m["criteria"] = strings.Join([]string{name, v(a), "*", app.NVDOtherEditions[0], "*", "*", "*", "*", "*"}, ":")
			return alone(m), says{word: otherEd}
		}
	}
	return alone(plain), means
}

var laterMajor = regexp.MustCompile(`^>=[2-9]\.0\.0,<[3-9]\.0\.0$`)
var modulePath = regexp.MustCompile(`/v[2-9][0-9]*$`)
var writtenRange = regexp.MustCompile(`^(?:(>=?)(?:0|1\.0\.(\d+)),)?(<=?)(?:1\.0\.(\d+)|2)$`)

// numbersIn reads versions as the list writes them, without the program's help.
func numbersIn(t *testing.T, text string) (all []int) {
	for n := range finished + 2 {
		for part := range strings.FieldsSeq(text) {
			if strings.HasPrefix(part, "U") || laterMajor.MatchString(part) {
				continue
			}
			m := writtenRange.FindStringSubmatch(part)
			from, to := 0, 0
			if m == nil {
				if _, err := fmt.Sscanf(part, "1.0.%d", &from); err != nil {
					t.Fatalf("%q is no version", text)
				}
				if n == from {
					all = append(all, n)
				}
				continue
			}
			if from, _ = strconv.Atoi(m[2]); m[2] == "" {
				from = -1
			}
			if to, _ = strconv.Atoi(m[4]); m[4] == "" {
				to = finished + 2
			}
			if (n > from || n == from && m[1] != ">") && (n < to || n == to && m[3] == "<=") {
				all = append(all, n)
			}
		}
	}
	return slices.Compact(all)
}

// TestDockerMixtures lets all sources of an app say random things of the same
// few holes. Each hole must be in the list with all versions, or U, or left out
// with its number and a reason.
func TestDockerMixtures(t *testing.T) {
	s := everything()
	s.small(t, &dockerVulns)
	r := rand.New(rand.NewPCG(3, 4))
	for round := range 600 {
		app := dockerApps[round%len(dockerApps)]
		type hole struct {
			said     []says
			goOnly   []says // by reports that nobody at Go looked at
			reviewed bool
		}
		holes := map[string]*hole{}
		about := func() string {
			id := fmt.Sprintf("CVE-2026-%d", 1000+r.IntN(5))
			if holes[id] == nil {
				holes[id] = &hole{}
			}
			return id
		}
		for i, p := range app.OSV {
			s.osv[p.Name] = nil
			for n := range 1 + r.IntN(4) {
				id, number := about(), fmt.Sprintf("GHSA-%d-%d", i, n)
				if p.Ecosystem == "Go" && r.IntN(2) == 0 {
					number = fmt.Sprintf("GO-%d-%d", i, n)
				}
				var statements []obj
				var means []says
				for range 1 + r.IntN(2) {
					statement, meaning := fromOSV(r, p)
					statements, means = append(statements, statement), append(means, meaning)
				}
				record := osvRecord(number, id, p, statements...)
				withdrawn := r.IntN(6) == 0
				if withdrawn {
					record["withdrawn"], means = "2026-01-03T00:00:00Z", []says{{word: rejected}}
				}
				h := holes[id]
				if strings.HasPrefix(number, "GO-") && r.IntN(2) == 0 {
					record["database_specific"] = obj{"review_status": "UNREVIEWED"}
					h.goOnly = append(h.goOnly, means...)
				} else {
					if strings.HasPrefix(number, "GHSA-") && r.IntN(2) == 0 {
						record["database_specific"] = obj{"github_reviewed": true}
						h.reviewed = h.reviewed || !withdrawn
					}
					h.said = append(h.said, means...)
				}
				s.osv[p.Name] = append(s.osv[p.Name], record)
			}
		}
		for _, name := range append([]string{app.NVDCPE}, app.NVDExtraCPEs...) {
			s.nvd[name] = nil
			used := map[string]bool{}
			for range 1 + r.IntN(4) {
				id := about()
				if used[id] {
					continue
				}
				used[id] = true
				record, h := nvdRecord(id), holes[id]
				switch r.IntN(8) {
				case 0:
					delete(record, "configurations")
					h.said = append(h.said, says{word: awaiting})
				case 1:
					record["vulnStatus"] = "Rejected"
					h.said = append(h.said, says{word: rejected})
				default:
					var all list
					for range 1 + r.IntN(2) {
						configuration, meaning := fromNVD(r, app, name)
						all, h.said = append(all, configuration), append(h.said, meaning)
					}
					record["configurations"] = all
				}
				s.nvd[name] = append(s.nvd[name], record)
			}
		}
		rows, err := dockerVulns.readPart(app.Name, firstDay, asker{ask: func(q string) (answer, error) {
			_, ans := s.answer(q)
			if strings.Contains(q, "security-advisories") || strings.Contains(q, "security_updates.json") {
				id := about()
				pkg := app.MakerPackages[0]
				end := 1 + r.IntN(finished-1)
				affected, patch := "<"+v(end), v(end)
				m := says{versions: upTo(0, end)}
				withdrawn := false
				switch r.IntN(6) {
				case 0:
					pkg = "new name"
					m = says{word: form}
				case 1:
					affected = "bad"
					m = says{word: form}
				case 2:
					if strings.Contains(q, "security-advisories") {
						withdrawn = true
						m = says{word: rejected}
					}
				case 3:
					if strings.Contains(q, "security-advisories") {
						patch = v(end + 1)
						if !app.MakerLicensePrefix {
							m.word = form
						}
					}
				}
				n := notice("GHSA-1111-2222-3333", pkg, affected, patch)
				if withdrawn {
					n["withdrawn_at"] = "2026-01-01"
				}
				if strings.Contains(q, "security_updates.json") {
					n = obj{"issue_id": "MMSA-2026-0001", "platform": pkg, "affected_versions": list{affected}}
				}
				n["cve_id"] = id
				ans.Body, _ = json.Marshal(list{n})
				holes[id].said = append(holes[id].said, m)
			}
			ans.Day = "2026-12-20"
			return ans, nil
		}})
		if err != nil {
			t.Fatal(app.Name, err)
		}
		got := map[string]Row{}
		for _, row := range rows {
			got[row.ID] = row
		}
		for id, h := range holes {
			all := h.said
			if !h.reviewed {
				all = append(all, h.goOnly...)
			}
			var want says
			words := map[string]bool{}
			for _, s := range all {
				want.versions = append(want.versions, s.versions...)
				words[s.word] = true
			}
			slices.Sort(want.versions)
			want.versions = slices.Compact(want.versions)
			code := "R"
			for _, w := range slices.Backward(outWords) {
				if words[w] {
					want.word = w
				}
			}
			if len(want.versions) > 0 || words["later-major"] {
				code, want.word = "Y", ""
			}
			for _, w := range slices.Backward(unclearWords) {
				if words[w] {
					code, want.word = "U", w
				}
			}
			row := got[app.Name+"/"+id]
			if row.Code != code || row.Why != want.word || code != "R" && !slices.Equal(numbersIn(t, row.B), want.versions) {
				t.Fatalf("round %d: %s %s: want %s %v, got %+v from %+v", round, app.Name, id, code, want, row, all)
			}
		}
		for id, row := range got { // the other numbers of the records
			if _, number, _ := strings.Cut(id, "/"); holes[number] == nil && row.Why == renumbered && row.Code == "R" && (number[0] == 'G' || strings.HasPrefix(number, "MMSA-")) {
				delete(got, id)
			}
		}
		if len(got) != len(holes) {
			t.Fatalf("round %d: %d holes became %d", round, len(holes), len(got))
		}
	}
}

// TestDockerOddAnswers: answers that are whole JSON, but not what was asked for.
// Only the part they belong to may be away.
func TestDockerOddAnswers(t *testing.T) {
	first := func(it obj, name string) obj { return it[name].(list)[0].(obj) }
	twice := func(name string) func(obj) {
		return func(it obj) { all := it[name].(list); all[1] = all[0] }
	}
	nvd, osv := "services.nvd.nist.gov", `"n8n"}}`
	hub, quay := "library/caddy/tags?page_size", "argoproj/argocd/tag/?limit=100&page=1"
	for what, c := range map[string]struct {
		k    *kind
		asks string
		part string
		odd  func(obj)
	}{
		"CISA has a number twice": {&dockerVulns, "cisagov", kev, twice("vulnerabilities")},
		"CISA has no number":      {&dockerVulns, "cisagov", kev, func(it obj) { first(it, "vulnerabilities")["cveID"] = "" }},
		"CISA counts one more":    {&dockerVulns, "cisagov", kev, func(it obj) { it["count"] = 99 }},
		"OSV has a record twice":  {&dockerVulns, osv, "n8n", twice("vulns")},
		"OSV speaks of another package": {&dockerVulns, osv, "n8n", func(it obj) {
			first(first(it, "vulns"), "affected")["package"] = osvPkg{Ecosystem: "npm", Name: "other"}
		}},
		"OSV leaves the date out":   {&dockerVulns, osv, "n8n", func(it obj) { delete(first(it, "vulns"), "modified") }},
		"OSV leaves the number out": {&dockerVulns, osv, "n8n", func(it obj) { delete(first(it, "vulns"), "id"); delete(first(it, "vulns"), "aliases") }},
		"NVD has a record twice":    {&dockerVulns, nvd + ":mongodb", "mongodb", twice("vulnerabilities")},
		"NVD speaks of another product": {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) {
			first(it, "vulnerabilities")["cve"] = nvdRecord("CVE-2026-1234", alone(product("cpe:2.3:a:a:b", "1", "*", "*", "*")))
		}},
		"NVD has no number":               {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { delete(first(it, "vulnerabilities")["cve"].(obj), "id") }},
		"NVD answers from elsewhere":      {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { it["startIndex"] = 1 }},
		"NVD counts something else":       {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { it["totalResults"] = 4 }},
		"NVD changes its count":           {&dockerVulns, "startIndex=3:mongodb", "mongodb", func(it obj) { it["totalResults"] = 9 }},
		"NVD knows nothing":               {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { it["totalResults"], it["vulnerabilities"] = 0, list{} }},
		"NVD's answer is old":             {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { it["timestamp"] = "2026-12-18T00:00:00.000" }},
		"NVD does not say when":           {&dockerVulns, nvd + ":mongodb", "mongodb", func(it obj) { delete(it, "timestamp") }},
		"Docker Hub ends too early":       {&dockerFP, hub, "caddy", func(it obj) { it["next"] = nil }},
		"Docker Hub's fingerprint is odd": {&dockerFP, hub, "caddy", func(it obj) { first(it, "results")["digest"] = "sha256:1234" }},
		"Docker Hub shows nothing":        {&dockerFP, hub, "caddy", func(it obj) { it["results"], it["count"], it["next"] = list{}, 0, nil }},
		"Quay answers another page":       {&dockerFP, quay, "argocd", func(it obj) { it["page"] = 2 }},
		"GHCR's manifest is something":    {&dockerFP, "mlflow/manifests/v1.0.2", "mlflow", func(it obj) { delete(it, "manifests") }},
	} {
		s := everything()
		s.small(t, c.k)
		was := s.edition(t, c.k, nil, dayNumber(0))
		s.grown()
		clean := s.edition(t, c.k, was, dayNumber(1))
		done := false
		host, name, _ := strings.Cut(c.asks, ":")
		s.spoil = func(question string, _ *int, ans *answer) {
			if strings.Contains(question, host) && strings.Contains(question, name) && !done {
				var it obj
				_ = json.Unmarshal(ans.Body, &it)
				c.odd(it)
				ans.Body, _ = json.Marshal(it)
				done = true
			}
		}
		got := s.edition(t, c.k, was, dayNumber(1))
		if !done || got.Away[c.part] != notWhole {
			t.Errorf("%s: asked %v, away %v", what, done, got.Away)
		}
		for _, p := range c.k.parts() {
			judge(t, what, p, was, clean, got, p == c.part)
		}
	}
}

// TestDockerArchive: a file that is no archive of such a day is refused as a whole.
func TestDockerArchive(t *testing.T) {
	for what, names := range map[string][]string{
		"twice": {"n8n/0001.json", "n8n/0001.json"}, "an unknown part": {"nobody/0001.json"}, "no answer": {"n8n/readme.txt"}, "kev": {"kev/0001.json"},
	} {
		path := filepath.Join(t.TempDir(), "2026-12-20_docker-fingerprints.zip")
		f, _ := os.Create(path)
		w := zip.NewWriter(f)
		for _, n := range names {
			member(t, w, n, []byte("{}"))
		}
		if err := errors.Join(w.Close(), f.Close()); err != nil {
			t.Fatal(err)
		}
		if _, err := readRelease(&dockerFP, path); !errors.Is(err, errRefused) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// TestDockerRecorded reads real answers of 29 December 2026. Those of kev, argocd
// and mlflow are shortened to one or two entries.
func TestDockerRecorded(t *testing.T) {
	data, err := os.ReadFile("testdata/docker/recorded.json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded map[string]map[string][]answer
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	for list, want := range map[string]map[string]int{
		"docker-vulns":        {"gpustack": 3 + 3, kev: 2}, // three holes, and the other numbers they go by
		"docker-fingerprints": {"activemq": 63, "argocd": 5, "mlflow": 3},
	} {
		for part, rows := range want {
			path := filepath.Join(t.TempDir(), "2026-12-29_"+list+".zip")
			f, _ := os.Create(path)
			w := zip.NewWriter(f)
			for i, ans := range recorded[list][part] {
				raw, _ := json.Marshal(ans)
				member(t, w, fmt.Sprintf("%s/%04d.json", part, i+1), raw)
			}
			if err := errors.Join(w.Close(), f.Close()); err != nil {
				t.Fatal(err)
			}
			if e, err := readRelease(kinds[list], path); err != nil || e.Away[part] != "" || len(e.today[part]) != rows {
				t.Errorf("%s of %s: %v, away %q, %d rows, want %d", part, list, err, e.trouble[part], len(e.today[part]), rows)
			}
		}
	}
}
