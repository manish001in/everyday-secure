package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The rules are in DESIGN.md. The records in testdata are real, everything
// called made is made up here.

var today = time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)

// nowhere is for commands that must not ask any source.
var nowhere = &source{}

type file struct{ name, data string }

// full is what a real edition must hold. The other tests use tiny releases.
var full = risk

func TestMain(m *testing.M) {
	for _, k := range []*kind{&npm, &pypi} {
		k.known, k.records, k.names = 3, 2, 1
	}
	risk.known, risk.years = 3, map[string]int{"2014": 1, "2017": 1, "2021": 1}
	if clock := os.Getenv(asProgram); clock != "" { // publish.sh calls this binary
		now, _ := time.Parse(time.RFC3339, clock)
		err := run(os.Args[1:], nil, now, os.Stdout)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
		os.Exit(exitCode(err))
	}
	os.Exit(m.Run())
}

func metric(id, date, auto, impact string) string {
	return fmt.Sprintf(`{"other":{"type":"ssvc","content":{"id":%q,"role":"CISA Coordinator","version":"2.0.3","timestamp":%q,"options":[{"Exploitation":"active"},{"Automatable":%q},{"Technical Impact":%q}]}}}`, id, date, auto, impact)
}

func made(id string, metrics ...string) file {
	return file{place(id), fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","dateUpdated":"2026-12-27T10:00:00.000Z"},"containers":{"cna":{},"adp":[{"providerMetadata":{"orgId":%q,"shortName":"CISA-ADP"},"metrics":[%s]}]}}`,
		id, cisa, strings.Join(metrics, ","))}
}

func simple(id, auto, impact string) file {
	return made(id, metric(id, "2026-12-01T00:00:00Z", auto, impact))
}

func anchorFiles() []file {
	return []file{
		{"cves/deltaLog.json", "[]"},
		simple("CVE-2014-0160", "yes", "partial"),
		simple("CVE-2017-0144", "no", "total"),
		simple("CVE-2021-44228", "yes", "total"),
	}
}

func realFiles(t *testing.T) []file {
	paths, err := filepath.Glob("testdata/records/*.json")
	if err != nil || len(paths) != 10 {
		t.Fatal(paths, err)
	}
	var files []file
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file{place(strings.TrimSuffix(filepath.Base(p), ".json")), string(b)})
	}
	return files
}

// innerZip packs like the zip program that the CVE List uses: sizes in front
// of the data and extra fields that say nothing.
func innerZip(t *testing.T, files []file) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		var packed bytes.Buffer
		z, _ := flate.NewWriter(&packed, 6)
		_, _ = z.Write([]byte(f.data))
		_ = z.Close()
		m, err := w.CreateRaw(&zip.FileHeader{Name: f.name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE([]byte(f.data)),
			CompressedSize64: uint64(packed.Len()), UncompressedSize64: uint64(len(f.data)), Extra: []byte{'u', 'x', 1, 0, 0}})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = m.Write(packed.Bytes())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func archive(t *testing.T, day string, cves []byte) string {
	path := filepath.Join(t.TempDir(), day+"_all_CVEs_at_midnight.zip.zip")
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	m, _ := w.Create(inner)
	_, _ = m.Write(cves)
	if err := errors.Join(w.Close(), os.WriteFile(path, b.Bytes(), 0o600)); err != nil {
		t.Fatal(err)
	}
	return path
}

func release28(t *testing.T, files ...file) string {
	return archive(t, "2026-12-28", innerZip(t, append(anchorFiles(), files...)))
}

func code(t *testing.T, f file) string {
	t.Helper()
	e, err := readRelease(&risk, release28(t, f))
	if err != nil {
		t.Fatal(err)
	}
	r, ok := e.byID()[strings.TrimSuffix(filepath.Base(f.name), ".json")]
	if !ok {
		return "absent"
	}
	return r.Code
}

func TestOneMetricOfCISADecides(t *testing.T) {
	e, err := readRelease(&risk, release28(t, realFiles(t)...))
	if err != nil {
		t.Fatal(err)
	}
	got := e.byID()
	for id, want := range map[string]string{
		"CVE-2024-54982":  "Y",
		"CVE-2026-151786": "N",
		"CVE-2026-151788": "N", // only the impact is total
		"CVE-2023-47390":  "N", // only automatable
		"CVE-2026-146676": "N", // its date is written with +00:00
		"CVE-2022-33657":  "N", // CISA's part has its older title
		"CVE-2025-60946":  "N", // the publisher judged too
		"CVE-2026-78111":  "",  // CISA has a part but no judgement in it
		"CVE-2026-123215": "",  // only the publisher judged, with yes and total
		"CVE-2024-8333":   "",  // withdrawn
	} {
		if got[id].Code != want {
			t.Errorf("%s: %q, want %q", id, got[id].Code, want)
		}
	}
	const id = "CVE-2026-1000"
	yes, no := metric(id, "2026-12-02T00:00:00Z", "yes", "partial"), metric(id, "2026-12-01T00:00:00Z", "no", "total")
	if c := code(t, made(id, yes, no)); c != "N" {
		t.Error("two judgements were joined into one:", c)
	}
	old, late := metric(id, "2026-12-01T00:00:00Z", "yes", "total"), metric(id, "2026-12-02T00:00:00Z", "no", "partial")
	if a, b := code(t, made(id, old, late)), code(t, made(id, late, old)); a != "N" || b != "N" {
		t.Error("the newest judgement must win in any order:", a, b)
	}
	foreign, withdrawn := simple(id, "yes", "total"), simple(id, "yes", "total")
	foreign.data = strings.Replace(foreign.data, cisa, "5a6e4751-2f3f-4070-9419-94fb35b644e8", 1)
	withdrawn.data = strings.Replace(withdrawn.data, "PUBLISHED", "REJECTED", 1)
	foreign.data = strings.Replace(foreign.data, "CISA-ADP", "OTHER", 1)
	if a, b := code(t, foreign), code(t, withdrawn); a != "absent" || b != "absent" {
		t.Error("another judge or a withdrawn hole got a line:", a, b)
	}
	split := metric(id, "2026-12-02T01:00:00+01:00", "yes", "total")
	if a, b := code(t, made(id, split, late)), code(t, made(id, late, split)); a != "U" || b != "U" {
		t.Error("two answers of one moment must stay open:", a, b)
	}
}

func TestNotKnownNeverBecomesNo(t *testing.T) {
	const id = "CVE-2026-1000"
	for _, c := range []struct{ auto, impact, want string }{
		{"yes", "total", "Y"}, {"no", "total", "N"}, {"yes", "partial", "N"}, {"no", "partial", "N"},
		{"no", "", "N"}, {"", "partial", "N"}, {"yes", "", "U"}, {"", "total", "U"}, {"", "", "U"},
		{"No", "", "U"}, {"none", "total", "U"}, {"yes", "none", "U"}, {"YES", "total", "U"},
	} {
		if got := code(t, simple(id, c.auto, c.impact)); got != c.want {
			t.Errorf("%q and %q gave %s, want %s", c.auto, c.impact, got, c.want)
		}
	}
	whole := metric(id, "2026-12-01T00:00:00Z", "no", "partial")
	for what, m := range map[string]string{
		"no options":        regexp.MustCompile(`,"options":\[.*\]`).ReplaceAllString(whole, ""),
		"options as text":   regexp.MustCompile(`"options":\[.*\]`).ReplaceAllString(whole, `"options":"no"`),
		"two answers":       strings.Replace(strings.Replace(whole, `"partial"`, `""`, 1), `{"Exploitation":"active"}`, `{"Automatable":"yes"}`, 1),
		"other hole's":      strings.Replace(whole, `"id":"CVE-2026-1000"`, `"id":"CVE-2026-1001"`, 1),
		"question renamed":  strings.Replace(strings.Replace(whole, "Automatable", "automatable", 1), "Technical Impact", "Impact", 1),
		"no content at all": `{"other":{"type":"ssvc"}}`,
	} {
		if got := code(t, made(id, m)); got != "U" {
			t.Errorf("%s gave %s, want U", what, got)
		}
	}
	if got := code(t, made(id)); got != "absent" {
		t.Errorf("no judgement gave %s, want no line", got)
	}
}

func TestAJudgementNeedsABelievableDate(t *testing.T) {
	const id = "CVE-2026-1000"
	for date, want := range map[string]string{
		"2026-12-28T23:59:59Z": "N", "2026-12-29T00:00:00Z": "U", "2031-01-01T00:00:00Z": "U",
		"": "U", "yesterday": "U", "2026-12-01": "U",
	} {
		if got := code(t, made(id, metric(id, date, "no", "partial"))); got != want {
			t.Errorf("dated %q gave %s, want %s", date, got, want)
		}
	}
	future, dated := metric(id, "2031-01-01T00:00:00Z", "yes", "total"), metric(id, "2026-12-01T00:00:00Z", "no", "partial")
	if a, b := code(t, made(id, future, dated)), code(t, made(id, dated, future)); a != "U" || b != "U" {
		t.Error("nobody can tell which judgement is the newest:", a, b)
	}
}

func TestEveryRecordIsReadOrNone(t *testing.T) {
	good := simple("CVE-2026-1000", "yes", "total")
	for what, f := range map[string]file{
		"broken":         {good.name, good.data[:len(good.data)-9]},
		"wrong hole":     {place("CVE-2026-1001"), good.data},
		"unknown state":  {good.name, strings.Replace(good.data, "PUBLISHED", "RESERVED", 1)},
		"wrong place":    {"cves/2025/1xxx/CVE-2026-1000.json", good.data},
		"wrong thousand": {"cves/2026/2xxx/CVE-2026-1000.json", good.data},
		"anchor doubled": simple("CVE-2014-0160", "yes", "partial"),
	} {
		if _, err := readRelease(&risk, release28(t, f)); err == nil {
			t.Error("accepted a record that is", what)
		}
	}
	whole := innerZip(t, append(anchorFiles(), good))
	table := bytes.Index(whole, []byte("PK\x01\x02"))
	lastFile := bytes.LastIndex(whole[:table], []byte("PK\x03\x04"))
	entry := bytes.LastIndex(whole, []byte("PK\x01\x02"))
	end := bytes.Index(whole, []byte("PK\x05\x06"))
	flags := slices.Clone(whole)
	binary.LittleEndian.PutUint16(flags[lastFile+6:], 8)
	sum := slices.Clone(whole)
	sum[lastFile+14]++
	sum[entry+16]++ // in the table too, so only the data can tell
	for what, b := range map[string][]byte{
		"cut in a file":              whole[:lastFile+60],
		"cut after the files":        whole[:table],
		"cut in the table":           whole[:entry],
		"without its last file":      slices.Concat(whole[:lastFile], whole[table:]),
		"without its last entry":     slices.Concat(whole[:entry], whole[end:]),
		"with sizes behind the data": flags,
		"with a wrong checksum":      sum,
	} {
		if _, err := readRelease(&risk, archive(t, "2026-12-28", b)); !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "layout: ") {
			t.Errorf("archive %s: %v", what, err)
		}
	}
	if _, err := readRelease(&risk, archive(t, "2026-12-28", whole)); err != nil {
		t.Error(err)
	}
}

func TestSameInputSameBytes(t *testing.T) {
	files := append(anchorFiles(), realFiles(t)...)
	files = append(files, simple("CVE-2026-1001", "yes", "total"), simple("CVE-2026-10000", "no", "total"),
		file{place("CVE-2020-1000"), strings.Replace(simple("CVE-2020-1000", "", "").data, "PUBLISHED", "REJECTED", 1)})
	a, err := readRelease(&risk, archive(t, "2026-12-28", innerZip(t, files)))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(files)
	b, err := readRelease(&risk, archive(t, "2026-12-28", innerZip(t, files)))
	if err != nil {
		t.Fatal(err)
	}
	b.Digest = a.Digest // the archives differ, their contents do not
	if !bytes.Equal(a.list(), b.list()) || !bytes.Equal(a.evidence(), b.evidence()) {
		t.Error("the order in the archive changed the edition")
	}
	lines := strings.SplitAfter(string(a.list()), "\n")
	rows := lines[5 : len(lines)-1]
	if !slices.IsSorted(rows) || len(rows) != 12 {
		t.Error("not sorted by bytes:", rows)
	}
	want := "format\trisk-list-1\nsource\t2026-12-28\ndigest\t" + a.Digest + "\ncount\t12\nnotice\tCVE List: Copyright © The MITRE Corporation."
	if !strings.HasPrefix(string(a.list()), want) {
		t.Error(string(a.list()))
	}
}

func TestAHalfFinishedRunLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "edition")
	try := func(path string) error {
		return run([]string{"build", "-first", "-out", out, path}, nowhere, today, io.Discard)
	}
	for _, path := range []string{
		release28(t, file{place("CVE-2026-1000"), "{"}),
		archive(t, "2026-12-28", innerZip(t, []file{simple("CVE-2026-1000", "yes", "total")})), // refused: no anchors
	} {
		if err := try(path); err == nil {
			t.Error("a bad release was accepted")
		}
	}
	// A judgement date that would break the evidence is only seen on reading back.
	e, err := readRelease(&risk, release28(t))
	if err != nil {
		t.Fatal(err)
	}
	e.Rows[0].Date = "a\tb"
	if e.save(out) == nil {
		t.Error("saved an edition that cannot be read back")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Error("left behind:", left)
	}
	if err := try(release28(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := load(&risk, out); err != nil {
		t.Error(err)
	}
	if try(release28(t)) == nil {
		t.Error("an edition was written over another")
	}
}

// big is a made edition with the anchors and n more holes, a tenth of them yes.
func big(source time.Time, n int) *Edition {
	e := &Edition{kind: &risk, Source: source, Digest: madeDigest(source), Rules: rules, Updated: source.Add(-time.Hour),
		Records: map[string]int{"2014": 1, "2017": 1, "2021": 1, "2026": 2 * n}}
	add := func(id, auto, impact string) {
		e.Rows = append(e.Rows, newRow(id, "2026-12-01T00:00:00Z", auto, impact, ""))
	}
	add("CVE-2014-0160", "yes", "partial")
	add("CVE-2017-0144", "no", "total")
	add("CVE-2021-44228", "yes", "total")
	for i := range n {
		auto := "no"
		if i%10 == 0 {
			auto = "yes"
		}
		add(fmt.Sprintf("CVE-2026-%d", 1_000_000+i), auto, "total")
	}
	return e
}

func madeDigest(day time.Time) string { return fmt.Sprintf("sha256:%064d", day.Unix()) }

func change(rows []Row, date, auto, impact string) {
	for i, r := range rows {
		why := ""
		if auto == unknown {
			why = "version"
		}
		rows[i] = newRow(r.ID, date, auto, impact, why)
	}
}

func TestEditionsOnlyGoForward(t *testing.T) {
	last := big(today, 100)
	for what, c := range map[string]struct {
		days   int
		change func(*Edition)
		want   error
	}{
		"the next day":               {1, func(e *Edition) {}, nil},
		"the same release":           {0, func(e *Edition) {}, errNothing},
		"another file of that day":   {0, func(e *Edition) { e.Digest = madeDigest(today.AddDate(1, 0, 0)); e.Updated = today.Add(time.Hour) }, errRefused},
		"an older release":           {-1, func(e *Edition) { e.Updated = today }, errRefused},
		"the same file, renamed":     {1, func(e *Edition) { e.Digest = last.Digest }, errRefused},
		"packed again, nothing new":  {1, func(e *Edition) { e.Updated = last.Updated }, errRefused},
		"no record changed for long": {9, func(e *Edition) { e.Updated = today }, errRefused},
	} {
		e := big(today.AddDate(0, 0, c.days), 100)
		c.change(e)
		if err := compare(last, e, &verdict{}); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestDoubtAboutTheReleaseRefusesIt(t *testing.T) {
	const n, same, later = 1000, "2026-12-01T00:00:00Z", "2026-12-20T00:00:00Z"
	mark := func(e *Edition, k int, code string) {
		for i := range k {
			r := &e.Rows[len(e.Rows)-1-i]
			*r = newRow(r.ID, r.Date, r.A, r.B, "vanished")
			r.Code = code
		}
	}
	for what, c := range map[string]struct {
		change func(*Edition)
		want   string // the rules that refuse it
	}{
		"nothing changed":             {func(e *Edition) {}, ""},
		"all doubt that is allowed":   {func(e *Edition) { mark(e, 20, "U") }, ""},
		"one doubt more":              {func(e *Edition) { mark(e, 21, "U") }, "doubt 1"},
		"unclear newer judgements":    {func(e *Edition) { change(e.Rows[n-50:], later, unknown, "total") }, "doubt 1"},
		"some rejected":               {func(e *Edition) { mark(e, 50, "R"); e.Rejected = 50 }, ""},
		"many rejected":               {func(e *Edition) { mark(e, n/9, "R"); e.Rejected = n / 9 }, "fewer 2"},
		"many judged again":           {func(e *Edition) { change(e.Rows[3:], later, "no", "total") }, "fewer 1"},
		"two years lost a record":     {func(e *Edition) { e.Records["2026"]--; delete(e.Records, "2014") }, "records 2"},
		"a famous hole rejected":      {func(e *Edition) { e.Rows[0].Code = "R"; e.Rejected = 1 }, "famous 1"},
		"a famous hole judged again":  {func(e *Edition) { change(e.Rows[2:3], later, "no", "total") }, "famous 1"},
		"hardly anything known":       {func(e *Edition) { change(e.Rows[1:], later, unknown, unknown) }, "famous 2, fewer 2, coverage 1, doubt 1, unclear 1"},
		"a line not from the last":    {func(e *Edition) { e.Rows = e.Rows[:len(e.Rows)-1] }, "memory 1"},
		"a date that went back":       {func(e *Edition) { change(e.Rows[9:10], "2026-11-30T00:00:00Z", "no", "total") }, "memory 1"},
		"an answer under an old date": {func(e *Edition) { change(e.Rows[9:10], same, "yes", "total") }, "memory 1"},
	} {
		e := big(today.AddDate(0, 0, 1), n)
		c.change(e)
		err := compare(big(today, n), e, &verdict{})
		if c.want == "" && err != nil || c.want != "" && (!errors.Is(err, errRefused) || !strings.Contains(err.Error(), "refused ("+c.want+"):")) {
			t.Errorf("%s: %v, want %q", what, err, c.want)
		}
	}
}

// shown is one judgement in a release of the test below.
type shown struct {
	at   int    // half days after 1 December
	code string // Y, N or n, the N for another reason
	odd  string // what the program cannot read about it
}

// releaseOf is the half day of edition n. Its release holds the next one too.
func releaseOf(n int) int { return 18 + 2*n }

func half(at int) time.Time { return today.AddDate(0, 0, -27).Add(time.Duration(at) * 12 * time.Hour) }

func (s shown) metric(id string) string {
	answers := map[string][2]string{"Y": {"yes", "total"}, "N": {"no", "total"}, "n": {"yes", "partial"}}[s.code]
	m := metric(id, half(s.at).Format(time.RFC3339), answers[0], answers[1])
	change := map[string][2]string{"version": {"2.0.3", "2.1.0"}, "role": {"Coordinator", "Analyst"},
		"question": {"options", "choices"}, "one question": {"Automatable", "Automation"}, "date": {":00Z", ":00.1234567Z"}}[s.odd]
	return strings.Replace(m, change[0], change[1], 1)
}

// history is a simple model of one hole: the letters ever read, by their moment.
type history map[int]map[string]bool

// see adds a release and says what the letter must be now, and of which moment.
func (h history) see(now []shown, release int) (string, int) {
	newest := 0
	for _, s := range now {
		if s.odd != "date" {
			newest = max(newest, s.at)
		}
	}
	unread, top := map[int]bool{}, map[int]bool{}
	for _, s := range now {
		if s.odd == "date" {
			s.at = max(newest, release)
		}
		if h[s.at] == nil {
			h[s.at] = map[string]bool{}
		}
		if top[s.at] = true; s.odd == "" {
			h[s.at][s.code] = true
		} else {
			unread[s.at] = true
		}
	}
	if len(h) == 0 {
		return "", 0
	}
	at := slices.Max(slices.Collect(maps.Keys(h)))
	if top[at] && !unread[at] && len(h[at]) == 1 {
		return strings.ToUpper(slices.Collect(maps.Keys(h[at]))[0]), at
	}
	return "U", at
}

// This is the class test over time, through build, check and the second count.
// The date of a hole never goes back, a definite answer always rests on the
// newest judgement ever seen, and a release with much doubt is refused.
func TestAnAnswerRestsOnTheNewestJudgementEverSeen(t *testing.T) {
	id := func(hole int) string { return fmt.Sprintf("CVE-2026-%d", 2000+hole) }
	stable := anchorFiles()
	for i := range 100 {
		stable = append(stable, simple(fmt.Sprintf("CVE-2026-%d", 5000+i), []string{"yes", "no"}[i%2], "total"))
	}
	for i, f := range stable {
		stable[i].data = strings.Replace(f.data, "2026-12-27T10", "2026-12-01T10", 1)
	}
	counted := map[string]int{}
	none, gone := []shown{}, []shown{{odd: "gone"}}
	// play builds one edition after the other. Each line of holes is one release.
	// If the last one must be refused, refused says how.
	play := func(what string, releases [][][]shown, wants []string, second bool, refused string) {
		t.Helper()
		dir, last, seen := t.TempDir(), "-first", map[int]history{}
		for n, holes := range releases {
			source := half(releaseOf(n))
			// Something else always changes, so the release itself is new.
			newer := made("CVE-2026-9000", shown{releaseOf(n) - 1, "N", ""}.metric("CVE-2026-9000"))
			newer.data = strings.Replace(newer.data, "2026-12-27T10:00:00.000Z", half(releaseOf(n)-1).Format(time.RFC3339), 1)
			files := append(slices.Clone(stable), newer)
			for h, now := range holes {
				if slices.Equal(now, gone) {
					holes[h] = none
					continue
				}
				var metrics []string
				for _, s := range now {
					metrics = append(metrics, s.metric(id(h)))
				}
				f := made(id(h), metrics...)
				f.data = strings.Replace(f.data, "2026-12-27T10", "2026-12-01T10", 1)
				if now == nil {
					f.data = strings.Replace(f.data, "PUBLISHED", "REJECTED", 1)
				}
				files = append(files, f)
			}
			path := archive(t, source.Format(time.DateOnly), innerZip(t, files))
			out, before := filepath.Join(dir, fmt.Sprint(n)), []string{"-last", last}
			if n == 0 {
				before = []string{"-first"}
			}
			err := run(slices.Concat([]string{"build"}, before, []string{"-out", out, path}), nowhere, source, io.Discard)
			if n == len(releases)-1 && refused != "" {
				if exitCode(err) != 1 || !strings.Contains(err.Error(), refused) {
					t.Errorf("%s: %v, want %q", what, err, refused)
				}
				return
			}
			if err = errors.Join(err, run(slices.Concat([]string{"check"}, before, []string{out}), nowhere, source, io.Discard)); err != nil {
				t.Fatalf("%s, edition %d: %v", what, n, err)
			}
			if second {
				if out, err := recount(path, out, last); err != nil {
					t.Fatal(what, n, out)
				}
			}
			last = out
			e, err := load(&risk, out)
			if err != nil {
				t.Fatal(err)
			}
			rows := e.byID()
			for h, now := range holes {
				if seen[h] == nil {
					seen[h] = history{}
				}
				want, at := seen[h].see(now, releaseOf(n))
				if want != "" && now == nil {
					want = "R"
				}
				r := rows[id(h)]
				if r.Code != want || wants != nil && string(wants[n][h]) != want {
					t.Fatalf("%s, edition %d of %v\nhole %d is %v, want %q", what, n, releases, h, r, want)
				}
				if want != "" && !r.at().Equal(half(at)) {
					t.Fatalf("%s, edition %d of %v\nhole %d has the wrong date: %v", what, n, releases, h, r)
				}
				counted[want]++
			}
		}
	}

	no, yes := func(at int) shown { return shown{at, "N", ""} }, func(at int) shown { return shown{at, "Y", ""} }
	odd := func(s shown, what string) shown { s.odd = what; return s }
	rejected := []shown(nil)
	// Each column is one hole, each line one release.
	play("back and forth", [][][]shown{
		{{no(1), odd(no(2), "version")}, {no(1), odd(no(2), "role")}, {no(3)}, {no(2)}, {no(2)}, {no(4)}, {no(4)}, {odd(no(1), "date")}},
		{{no(1)}, {yes(1)}, {no(1)}, {yes(2)}, none, rejected, {no(4), no(2)}, {no(3)}},
		{{yes(3)}, {yes(2)}, {yes(2)}, {no(2)}, {no(2)}, {yes(2)}, {yes(5)}, {yes(20)}},
	}, []string{"UUNNNNNU", "UUUUURNU", "YYUUNUYY"}, true, "")

	// The program learns to read what it could not. What was read before counts.
	play("learned", [][][]shown{
		{{odd(yes(1), "version")}, {odd(yes(1), "one question")}, {yes(1)}, {yes(1)}, {yes(1), no(1)}, {odd(no(1), "role")}, {no(1)}, {{1, "n", ""}}},
		{none, rejected, {odd(yes(1), "version")}, {odd(no(1), "version")}, none, {odd(no(1), "role"), yes(1)}, {no(1)}, {yes(1)}},
		{{yes(1)}, {yes(1)}, {yes(1)}, {no(1)}, {yes(1)}, {no(1)}, {no(1), odd(no(1), "version")}, {yes(1)}},
	}, []string{"UUYYUUNN", "URUUUUNU", "YYYUUUUU"}, true, "")

	// A judgement without a date, together with others of the release's day, in
	// every order. One of them can be read, so its answer is remembered.
	a, b, undated := yes(releaseOf(0)+1), no(releaseOf(0)+1), odd(yes(1), "date")
	play("orders", [][][]shown{
		{{a, b, undated}, {a, undated, b}, {b, a, undated}, {b, undated, a}, {undated, a, b}, {undated, b, a}, {a, undated}, {undated, a}, {undated, no(1)}},
		slices.Repeat([][]shown{{no(releaseOf(0))}}, 9),
		slices.Repeat([][]shown{{b}}, 9),
		slices.Repeat([][]shown{{no(releaseOf(3))}}, 9),
	}, []string{"UUUUUUUUU", "UUUUUUUUN", "UUUUUUUUN", "NNNNNNNNN"}, true, "")

	// CISA starts to write new judgements in another way and leaves the old ones.
	batch := func(k int, s shown) [][]shown { return slices.Repeat([][]shown{{s}}, k) }
	for _, what := range []string{"version", "role", "one question", "date"} {
		word := strings.TrimPrefix(what, "one ")
		play("a new "+what, [][][]shown{{}, batch(400, odd(no(2), what))}, nil, false,
			"refused (doubt 1, unclear 1):\n  unclear: 400 rows are U, at most 100 may be: "+word+" 400\n  doubt: 400 holes are newly U, at most 20 may be: "+word+" 400")
	}
	play("just too many at once", [][][]shown{{}, batch(21, odd(no(2), "version"))}, nil, false, "refused (doubt 1)")
	play("not too many", [][][]shown{{}, batch(20, odd(no(2), "version")), batch(20, no(2))}, nil, true, "")
	play("gone and back", [][][]shown{{{no(1)}, {yes(1)}}, {gone, gone, none, none}, {{no(1)}, {no(1)}, none, none}},
		nil, true, "")
	play("lost from sight", [][][]shown{batch(21, no(2)), batch(21, odd(no(3), "version"))}, nil, false, "version 21")
	play("vanished", [][][]shown{batch(21, no(2)), slices.Repeat([][]shown{none}, 21)}, nil, false, "vanished 21")
	play("the records too", [][][]shown{batch(21, no(2)), {}}, nil, false, "missing 21")
	play("older", [][][]shown{batch(21, no(2)), batch(21, no(1))}, nil, false, "older 21")
	play("contradicted", [][][]shown{batch(21, no(2)), batch(21, yes(2))}, nil, false, "disagreement 21")
	play("a first edition in doubt", [][][]shown{batch(101, odd(no(2), "role"))}, nil, false, "refused (unclear 1)")
	play("a first edition with some", [][][]shown{batch(100, odd(no(2), "role"))}, nil, false, "")
	play("a normal day, then a quiet one", [][][]shown{{}, batch(400, no(2)), batch(400, no(2))}, nil, true, "")
	var slow [][][]shown
	for day := range 8 {
		slow = append(slow, batch(15*day, odd(no(2), "version")))
	}
	play("a slow change", slow, nil, false, "refused (unclear 1):\n  unclear: 105 rows are U, at most 100 may be: version 105")
	play("a slow change, understood in time", append(slow[:7:7], batch(90, no(2))), nil, false, "")

	random := rand.New(rand.NewPCG(28, 12))
	for round := range 12 {
		var releases [][][]shown
		for n := range 6 {
			holes := make([][]shown, 8)
			for h := range holes {
				switch k := random.IntN(12); k {
				case 0:
				case 1, 2:
					holes[h] = none
				default:
					for range 1 + k/5 {
						s := shown{1 + random.IntN(5), []string{"Y", "N", "n"}[random.IntN(3)], ""}
						if random.IntN(6) == 0 {
							s.at = releaseOf(n) + random.IntN(2)
						}
						if random.IntN(5) == 0 {
							s.odd = []string{"version", "role", "question", "date"}[random.IntN(4)]
						}
						holes[h] = append(holes[h], s)
					}
				}
			}
			releases = append(releases, holes)
		}
		play("random", releases, nil, round < 4, "")
	}
	for _, letter := range []string{"Y", "N", "U", "R", ""} {
		if counted[letter] < 20 {
			t.Errorf("the editions hardly ever gave %q: %v", letter, counted)
		}
	}
}

func TestTheVeryFirstEditionMustBeFull(t *testing.T) {
	small := risk
	defer func() { risk = small }()
	e, err := readRelease(&risk, release28(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := compare(nil, e, &verdict{}); err != nil {
		t.Fatal(err)
	}
	risk = full
	if err = compare(nil, e, &verdict{}); !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "refused (records 28, coverage 1):") {
		t.Error("three records passed as a full release:", err)
	}
	// The public list alone shows it too.
	list := big(today, full.known-4)
	v := &verdict{}
	if list.sound(v); !slices.Equal(v.rules, []string{"coverage"}) {
		t.Error("one answer less than a full list has:", v.reasons)
	}
	list, v = big(today, full.known-3), &verdict{}
	if list.sound(v); v.err() != nil {
		t.Error("as many answers as a full list has:", v.err())
	}
}

func TestSizesAreThoseOfThePublishedFile(t *testing.T) {
	for _, c := range []struct {
		rows, packed    int
		refused, warned bool
	}{{100, 0, false, false}, {maxRows / 2, 0, false, true}, {maxRows + 1, 0, true, true}, {100, maxPacked / 2, false, true}, {100, maxPacked, false, true}, {100, maxPacked + 1, true, false}} {
		e := big(today, c.rows-3)
		if c.packed > 0 {
			e.packed = make([]byte, c.packed)
		}
		v := &verdict{}
		if e.sound(v); (v.err() != nil) != c.refused || (len(v.warns) > 0) != c.warned {
			t.Error(c, v.err(), v.warns)
		}
	}
}

// ES stops reading at a longer line.
func TestALineIsNoLongerThanESReads(t *testing.T) {
	for extra, refused := range map[int]bool{0: false, 1: true} {
		e := big(today, 100)
		e.Rows[len(e.Rows)-1].ID = "CVE-2027-" + strings.Repeat("1", maxLine-len("CVE-2027-\tN\n")+extra)
		v := &verdict{}
		if e.sound(v); slices.Contains(v.rules, "size") != refused {
			t.Error(extra, v.reasons)
		}
	}
}

func TestAMissingLastEditionIsSaid(t *testing.T) {
	path, dir := release28(t), t.TempDir()
	out := filepath.Join(dir, "new")
	for _, args := range [][]string{
		{"build", "-out", out, path},
		{"build", "-last", dir, "-first", "-out", out, path},
		{"build", "-first", "-accept", "fewer", "-reason", "none", "-out", out, path},
	} {
		if err := run(args, nowhere, today, io.Discard); exitCode(err) != 2 {
			t.Error(args, err)
		}
	}
	if err := run([]string{"build", "-last", dir, "-out", out, path}, nowhere, today, io.Discard); exitCode(err) != 1 {
		t.Error("an empty folder passed as the last edition:", err)
	}
}

func TestAwayOldAndNothingNewStayApart(t *testing.T) {
	path := release28(t, realFiles(t)...)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := readRelease(&risk, path)
	if err != nil {
		t.Fatal(err)
	}
	name, digest, status := filepath.Base(path), e.Digest, http.StatusOK
	body, assets := data, ""
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	src := &source{server.URL + "/api", server.URL + "/files/"}
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `[{"assets":[]},{"assets":[%s{"name":%q,"state":"uploaded","size":%d,"digest":%q,"browser_download_url":%q},{"name":"2026-12-27_all_CVEs_at_midnight.zip.zip","state":"uploaded","size":1,"digest":%q,"browser_download_url":%q}]}]`,
			assets, name, len(data), digest, src.files+name, "none", src.files+"older")
	})
	mux.HandleFunc("/files/"+name, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the token went to the download")
		}
		_, _ = w.Write(body)
	})
	t.Setenv("GITHUB_TOKEN", "made-up")
	last := filepath.Join(t.TempDir(), "last")
	if err := e.save(last); err != nil {
		t.Fatal(err)
	}
	fetch := func(now time.Time, args ...string) (int, []os.DirEntry) {
		to := t.TempDir()
		err := run(append([]string{"fetch", "-to", to}, args...), src, now, io.Discard)
		left, _ := os.ReadDir(to)
		return exitCode(err), left
	}
	check := func(what string, want int, now time.Time, args ...string) {
		t.Helper()
		got, left := fetch(now, args...)
		if got != want || (want == 0) != (len(left) == 1) {
			t.Errorf("%s: exit %d, want %d, left %v", what, got, want, left)
		}
	}
	check("a new release", 0, today, "-first")
	check("the release of the last edition", 5, today, "-last", last)
	check("a release from the future", 1, today.Add(-time.Hour), "-first")
	check("an old release", 4, today.Add(staleAfter+time.Minute), "-first")
	check("old wins over nothing new", 4, today.Add(staleAfter+time.Minute), "-last", last)
	body = data[:len(data)-1]
	check("a short download", 3, today, "-first")
	body = append(slices.Clone(data[:len(data)-1]), 'x')
	check("a changed download", 3, today, "-first")
	body = data
	assets = fmt.Sprintf(`{"name":"2026-12-29_all_CVEs_at_midnight.zip.zip","state":"uploaded","size":9,"digest":%q,"browser_download_url":%q},`, digest, server.URL+"/elsewhere")
	check("a newer file at another address", 1, today.AddDate(0, 0, 1), "-first")
	assets = fmt.Sprintf(`{"name":%q,"state":"uploaded","size":%d,"digest":%q,"browser_download_url":%q},`, name, len(data), madeDigest(today), src.files+name)
	check("two different files for one day", 1, today, "-first")
	assets = `{"name":"2026-12-26_all_CVEs_at_midnight.zip.zip","state":"uploaded","digest":"a"},{"name":"2026-12-26_all_CVEs_at_midnight.zip.zip","state":"uploaded","digest":"b"},`
	check("an older day in a mess, seen first", 0, today, "-first")
	assets = fmt.Sprintf(`{"name":%q,"state":"uploaded","size":%d,"digest":%q,"browser_download_url":%q},`, name, maxRelease+1, digest, src.files+name)
	check("a file far too big", 1, today, "-first")
	assets, digest = "", ""
	check("no digest", 1, today, "-first")
	digest, status = e.Digest, http.StatusForbidden
	check("GitHub refuses", 3, today, "-first")
	server.Close()
	check("no connection", 3, today, "-first")

	other := *e
	other.Rules = "older"
	made := filepath.Join(t.TempDir(), "other")
	if err := other.save(made); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check", "-first", made}, src, today, io.Discard); exitCode(err) != 1 || !strings.Contains(err.Error(), "refused (rules 1)") {
		t.Error("an edition made under other rules:", err)
	}
	if _, err := load(&risk, made); err != nil {
		t.Error("it must still do as the last edition:", err)
	}
	// Whatever the fetch found, the day is asked again before publishing.
	if err := run([]string{"check", "-first", last}, src, today, io.Discard); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		now  time.Time
		want int
	}{{today.Add(-time.Hour), 1}, {today.Add(staleAfter + time.Minute), 4}} {
		if err := run([]string{"check", "-first", last}, src, c.now, io.Discard); exitCode(err) != c.want {
			t.Error("a delayed or early publication:", c, err)
		}
	}
}

func packed(t *testing.T, list string) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = z.Write([]byte(list))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestAPublishedListThatIsOldOrDamagedIsNoticed(t *testing.T) {
	e := big(today, 10)
	var served []byte
	encoding := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("asked for another layer of packing")
		}
		if encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = w.Write(served)
	}))
	defer server.Close()
	age := func(what string, now time.Time, want int) {
		t.Helper()
		if err := run([]string{"age", server.URL}, nowhere, now, io.Discard); exitCode(err) != want {
			t.Errorf("%s: %v, want exit %d", what, err, want)
		}
	}
	served = e.pack(e.list())
	age("fresh", today.Add(18*time.Hour), 0)
	age("one missed", today.Add(42*time.Hour), 4)
	age("from the future", today.Add(-time.Minute), 1)
	encoding = "gzip"
	age("packed again on the way", today, 3)
	encoding = ""
	good := string(e.list())
	for what, list := range map[string]string{
		"cut":                  good[:len(good)-1],
		"a line short":         good[:strings.LastIndex(good[:len(good)-1], "\n")+1],
		"other letter":         good[:len(good)-2] + "X\n",
		"doubled line":         strings.Replace(good, "CVE-2017-0144", "CVE-2014-0160", 1),
		"without terms":        strings.Replace(good, "MITRE", "", 1),
		"other format":         strings.Replace(good, risk.listFormat(), "risk-list-2", 1),
		"no such digest":       strings.Replace(good, "sha256:0", "sha256:", 1),
		"a famous hole turned": strings.Replace(good, "CVE-2021-44228\tY", "CVE-2021-44228\tN", 1),
		"empty":                string((&Edition{kind: &risk, Source: today, Digest: e.Digest}).list()),
	} {
		served = packed(t, list)
		age(what, today, 1)
	}
	served = packed(t, strings.Replace(good, "CVE-2021-44228\tY", "CVE-2021-44228\tN", 1))
	age("damaged and old", today.Add(42*time.Hour), 1)
	served = append(e.pack(e.list())[:len(e.pack(e.list())):len(e.pack(e.list()))], 'x')
	age("something behind it", today, 1)
	served = []byte(good)
	age("not packed", today, 1)
	server.Close()
	age("gone", today, 3)
}

func TestEvidenceIsCheckedWhenReadBack(t *testing.T) {
	e := big(today, 10)
	change(e.Rows[len(e.Rows)-1:], "2026-12-28T00:00:00Z", unknown, unknown)
	e.Rows[len(e.Rows)-2].Code = "R"
	e.Rejected = 2
	good := string(e.evidence())
	if back, err := parse(&risk, []byte(good), (*Edition).evidence); err != nil || string(back.evidence()) != good {
		t.Fatal(err)
	}
	for what, c := range map[string][2]string{
		"a date in short":        {"N\t2026-12-01T00:00:00Z", "N\t2026-12-01"},
		"lines in a mess":        {"CVE-2017-0144", "CVE-2021-44229"},
		"no date":                {"N\t2026-12-01T00:00:00Z", "N\tyesterday"},
		"a date to come":         {"N\t2026-12-01T00:00:00Z", "N\t2026-12-29T00:00:00Z"},
		"an unknown word":        {"no\ttotal", "no\tmaybe"},
		"another unknown word":   {"yes\tpartial", "often\tpartial"},
		"a letter that is wrong": {"N\t2026", "Y\t2026"},
		"a reason nobody knows":  {"\tversion\n", "\tsomehow\n"},
		"no reason":              {"\tversion\n", "\t-\n"},
		"a reason too many":      {"partial\t-", "partial\tversion"},
		"a later change":         {"updated\t2026-12-27", "updated\t2026-12-29"},
		"no change":              {"updated\t2026-12-27T23:00:00Z", "updated\t"},
		"no number of records":   {"records\t2014\t1", "records\t2014\t"},
		"less rejected":          {"rejected\t2", "rejected\t0"},
		"rejected below zero":    {"rejected\t2", "rejected\t-2"},
		"a year twice":           {"records\t2017", "records\t2014"},
		"a name that is no hole": {"CVE-2014-0160", "CVE-2014-016"},
		"years in a mess":        {"records\t2014", "records\t2018"},
		"not a year":             {"records\t2014", "records\t+201"},
		"records below zero":     {"records\t2014\t1", "records\t2014\t-1"},
		"judged but not there":   {"records\t2026\t20", "records\t2026\t2"},
		"a hole twice":           {"CVE-2026-1000001", "CVE-2026-1000000"},
		"counted wrongly":        {"count\t12", "count\t13"},
	} {
		bad := strings.Replace(good, c[0], c[1], 1)
		if _, err := parse(&risk, []byte(bad), (*Edition).evidence); bad == good || !errors.Is(err, errBroken) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// The evidence must give exactly the list.
	dir := filepath.Join(t.TempDir(), "edition")
	if err := e.save(dir); err != nil {
		t.Fatal(err)
	}
	list := strings.Replace(string(e.list()), "CVE-2014-0160\tN", "CVE-2014-0160\tY", 1)
	if err := os.WriteFile(filepath.Join(dir, risk.listFile()), packed(t, list), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := load(&risk, dir); !errors.Is(err, errBroken) {
		t.Error("list and evidence differ:", err)
	}
	if _, err := parse(&risk, regexp.MustCompile(`records\t.*\n`).ReplaceAll([]byte(good), nil), (*Edition).evidence); !errors.Is(err, errBroken) {
		t.Error("no numbers of records:", err)
	}
}

func recount(archive, dir, last string) (string, error) {
	out, err := exec.Command("python3", "-I", "recount.py", archive, dir, last).CombinedOutput()
	return string(out), err
}

// This is the class test: whatever is there but not proven is U or stops the
// edition, in both readers.
func TestNothingIsTakenForGoodUnproven(t *testing.T) {
	const id = "CVE-2026-1000"
	no, yes := metric(id, "2026-12-01T00:00:00Z", "no", "partial"), metric(id, "2026-12-01T00:00:00Z", "yes", "total")
	with := func(m string, pairs ...string) string {
		out := strings.NewReplacer(pairs...).Replace(m)
		if out == m {
			t.Fatal("nothing replaced", pairs)
		}
		return out
	}
	newer := func(m string) string { return with(m, "12-01T", "12-02T") }
	files, want := realFiles(t), map[string]string{}
	add := func(what, code, org string, metrics ...string) {
		own := fmt.Sprintf("CVE-2026-%d", 2000+len(want))
		f := made(id, metrics...)
		data := strings.ReplaceAll(f.data, id, own)
		files = append(files, file{place(own), strings.Replace(data, `"orgId":"`+cisa+`","shortName":"CISA-ADP"`, org, 1)})
		want[own] = code + " " + what
	}
	both := `"orgId":"` + cisa + `","shortName":"CISA-ADP"`
	add("recognised", "N", both, no)
	add("recognised, yes", "Y", both, yes)
	add("another version", "U", both, with(no, "2.0.3", "99.0.0"))
	add("no version", "U", both, with(no, `"version":"2.0.3",`, ""))
	add("another role", "U", both, with(no, "Coordinator", "Supplier"))
	add("another type", "U", both, with(no, `"ssvc"`, `"ssvc3"`))
	add("another writing of the type", "U", both, with(no, `"ssvc"`, `"SSVC"`))
	add("a new kind of metric", "U", both, no, `{"ssvcV3":{}}`)
	add("a metric CISA is known for", "N", both, no, `{"other":{"type":"kev","content":{}}}`, `{"cvssV3_1":{}}`)
	add("names in capitals", "U", both, with(no, `"options"`, `"Options"`))
	add("an unclear one is the newest", "U", both, no, with(newer(yes), "2.0.3", "3.0.0"))
	add("an unclear one is the oldest", "N", both, newer(no), with(yes, "2.0.3", "3.0.0"))
	add("one has no date", "U", both, no, with(yes, "2026-12-01T", "some day "))
	add("two of one moment", "U", both, yes, no)
	add("the other way round", "U", both, no, yes)
	add("a question that is none", "U", both, with(no, `{"Exploitation":"active"}`, `7`))
	add("an answer of another kind", "U", both, with(no, `"no"`, `{}`))
	add("another hole's number", "U", both, with(no, id, "CVE-2026-9999"))
	add("an empty answer first", "U", both, with(no, `{"Exploitation":"active"}`, `{"Automatable":null}`, `"partial"`, `"total"`))
	add("no metrics", "", both)
	add("finer than a microsecond", "U", both, with(no, "00:00:00Z", "00:00:00.1234567Z"))
	add("asked twice", "U", both, with(no, `{"Exploitation":"active"}`, `{"Automatable":"no"}`, `"partial"`, `"total"`))
	add("CISA's number, another name", "U", `"orgId":"`+cisa+`","shortName":"OTHER"`, no)
	add("CISA's name, another number", "U", `"orgId":"5a6e4751","shortName":"CISA-ADP"`, no)
	add("somebody else", "", `"orgId":"5a6e4751","shortName":"OTHER"`, no)

	// A change dated after the release says nothing about how new it is.
	late := made("CVE-2026-1001")
	files = append(files, file{late.name, with(late.data, "2026-12-27T10", "2031-01-01T10", `"metrics":[]`, `"metrics":null`)})

	path := release28(t, files...)
	e, err := readRelease(&risk, path)
	if err != nil {
		t.Fatal(err)
	}
	if n := e.tally().published; n != 38 {
		t.Error("published records:", n)
	}
	rows := e.byID()
	for own, w := range want {
		if code, what, _ := strings.Cut(w, " "); rows[own].Code != code {
			t.Errorf("%s gave %q, want %q", what, rows[own].Code, code)
		}
	}
	dir := filepath.Join(t.TempDir(), "edition")
	if err := e.save(dir); err != nil {
		t.Fatal(err)
	}
	if out, err := recount(path, dir, "-first"); err != nil || !strings.Contains(out, "published 38, rejected 1, judged 33: yes 3, no 11, incomplete 19") {
		t.Error(out, err)
	}

	good := made(id, no)
	for what, f := range map[string]file{
		"an answer given twice":           made(id, with(no, `{"Automatable":"no"}`, `{"Automatable":"yes","Automatable":"no"}`)),
		"an answer given twice, late":     made(id, with(no, `{"Exploitation":"active"}`, `7`, `{"Automatable":"no"}`, `{"Automatable":"yes","Automatable":"no"}`)),
		"a version given twice":           made(id, with(no, `"version":"2.0.3"`, `"version":"99","version":"2.0.3"`)),
		"a type given twice":              made(id, with(no, `"type":"ssvc"`, `"type":"kev","type":"ssvc"`)),
		"a state given twice":             {good.name, with(good.data, `"state"`, `"state":"REJECTED","state"`)},
		"a provider given twice":          {good.name, with(good.data, `"orgId"`, `"orgId":"x","orgId"`)},
		"metrics given twice":             {good.name, with(good.data, `"metrics"`, `"metrics":[],"metrics"`)},
		"parts given twice":               {good.name, with(good.data, `"adp"`, `"adp":[],"adp"`)},
		"containers given twice":          {good.name, with(good.data, `"containers"`, `"containers":{},"containers"`)},
		"a new way to name records":       {"cves/2026/1xxx/cve-2026-1000.json", good.data},
		"another ending":                  {"cves/2026/1xxx/CVE-2026-1000.json5", good.data},
		"another folder":                  {"records/2026/1xxx/CVE-2026-1000.json", good.data},
		"the wrong thousand":              {"cves/2026/2xxx/CVE-2026-1000.json", good.data},
		"a file nobody knows":             {"cves/2026/1xxx/notes.json", "[]"},
		"a record under another's number": {place("CVE-2026-1001"), good.data},
	} {
		path := release28(t, f)
		if _, err := readRelease(&risk, path); !errors.Is(err, errRefused) {
			t.Errorf("%s: %v", what, err)
		}
		if out, err := recount(path, dir, "-first"); err == nil || strings.Contains(out, "disagrees") || strings.Contains(out, "Traceback") {
			t.Errorf("%s, second count: %s", what, out)
		}
	}
}

func TestASecondCountNoticesEveryChange(t *testing.T) {
	path := release28(t, simple("CVE-2026-1001", "yes", ""), file{place("CVE-2026-1002"), strings.Replace(simple("CVE-2026-1002", "no", "").data, "PUBLISHED", "REJECTED", 1)})
	e, err := readRelease(&risk, path)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string][3]string{
		"nothing":      {"", "", ""},
		"a letter":     {risk.listFile(), "CVE-2026-1001\tU", "CVE-2026-1001\tN"},
		"a line":       {risk.listFile(), "CVE-2026-1001\tU\n", ""},
		"the day":      {risk.listFile(), "2026-12-28", "2026-12-29"},
		"a date":       {risk.evidenceFile(), "U\t2026-12-01", "U\t2026-12-02"},
		"a reason":     {risk.evidenceFile(), "question", "version"},
		"the records":  {risk.evidenceFile(), "records\t2026\t2", "records\t2026\t3"},
		"the rejected": {risk.evidenceFile(), "rejected\t1", "rejected\t0"},
		"the change":   {risk.evidenceFile(), "updated\t2026-12-27T10", "updated\t2026-12-27T11"},
	} {
		list, proof := string(e.list()), string(e.evidence())
		if c[0] == risk.listFile() {
			list = strings.Replace(list, c[1], c[2], 1)
		} else if c[0] == risk.evidenceFile() {
			proof = strings.Replace(proof, c[1], c[2], 1)
		}
		dir := t.TempDir()
		if err := errors.Join(os.WriteFile(filepath.Join(dir, risk.listFile()), packed(t, list), 0o600), os.WriteFile(filepath.Join(dir, risk.evidenceFile()), []byte(proof), 0o600)); err != nil {
			t.Fatal(err)
		}
		if out, err := recount(path, dir, "-first"); (err == nil) != (what == "nothing") || err != nil && !strings.Contains(out, "disagrees") {
			t.Errorf("a change of %s: %s", what, out)
		}
	}
}

func TestTheMarkCoversAllCode(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range append(files, "recount.py") {
		if _, err := sources.ReadFile(name); err != nil && !strings.HasSuffix(name, "_test.go") {
			t.Error(err)
		}
	}
}

func TestTheWorkflowsMayDoLittle(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	daily, list, watch := read(".github/workflows/daily.yml"), read(".github/workflows/list.yml"), read(".github/workflows/watch.yml")
	maker, publisher, ok := strings.Cut(list, "\n  publish:\n")
	if !ok || strings.Contains(maker+watch, ": write") || strings.Count(publisher, ": write") != 1 || strings.Count(daily, ": write") != 1 {
		t.Error("only the publishing job may write")
	}
	for name, text := range map[string]string{"daily": daily, "list": list, "watch": watch} {
		_, on, _ := strings.Cut(text, "\non:\n")
		on, _, _ = strings.Cut(on, "\npermissions: {}\n")
		starts := `^  schedule:\n(    - cron: '[0-9 *]+'\n)+$`
		if name == "list" {
			starts = `^  workflow_call:\n    inputs:\n      list:\n        type: string\n        required: true\n$`
		}
		if !regexp.MustCompile(starts).MatchString(on) {
			t.Errorf("%s starts by more than it should, or with rights: %q", name, on)
		}
		pins := regexp.MustCompile(`uses: (actions/[a-z-]+@[0-9a-f]{40} # v[0-9]+|\./\.github/workflows/list\.yml)\n`)
		if len(pins.FindAllString(text, -1)) != strings.Count(text, "uses:") {
			t.Error(name, "uses an action without a fixed version")
		}
		if strings.Contains(text, "-first") {
			t.Error(name, "makes an exception by itself")
		}
	}
	// No list may stop another one or be left out, neither when it is made nor
	// when it is watched.
	names := strings.Join(slices.Sorted(maps.Keys(kinds)), ", ")
	for name, text := range map[string]string{"daily": daily, "watch": watch} {
		found := regexp.MustCompile(`\n        list: \[(.*)\]\n`).FindStringSubmatch(text)
		if found == nil || strings.Join(slices.Sorted(slices.Values(strings.Split(found[1], ", "))), ", ") != names {
			t.Error(name, "does not take every list:", found)
		}
		if !strings.Contains(text, "\n      fail-fast: false\n") || strings.Contains(text, "continue-on-error") {
			t.Error(name, "lets one list stop another, or hides that one failed")
		}
	}
	// Two that push at the same time would disturb each other.
	if !strings.Contains(daily, "\n      max-parallel: 1\n") {
		t.Error("lists are published at the same time")
	}
	// Only this shell stops when the part in front of tee fails.
	if !strings.Contains(publisher, `./publish.sh "$RUNNER_TEMP/risklist" "$LIST" edition`) || strings.Contains(publisher, "git push") {
		t.Error("something else than publish.sh publishes")
	}
	if strings.Contains(list, "| tee") && !strings.Contains(list, "\n    shell: bash\n") {
		t.Error("a refusal would be hidden by tee")
	}
	if !strings.Contains(read("SOURCES.md"), risk.notice[strings.Index(risk.notice, "MITRE hereby"):]) {
		t.Error("SOURCES.md has other terms than the files")
	}
}
