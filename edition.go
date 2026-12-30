package main

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const idForm = `CVE-[0-9]{4}-[0-9]{4,19}`

var (
	yearForm   = regexp.MustCompile(`^[0-9]{4}$`)
	recordID   = regexp.MustCompile(`^` + idForm + `$`)
	recordFile = regexp.MustCompile(`^cves/.*/(` + idForm + `)\.json$`)
	otherFile  = regexp.MustCompile(`^cves/(([0-9]{4}/)?([0-9]+xxx/)?|delta\.json|deltaLog\.json)$`)
	digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// rules changes with every line that decides what an edition says or how it is
// checked. An edition made under other rules is made again, not published.
//
//go:embed archive.go checks.go claim.go corrections.tsv docker_apps.go docker_apps.json docker_build.go docker_days.go docker_fetch.go edition.go kinds.go main.go maker.go malware.go record.go source.go recount.py
var sources embed.FS

var rules = func() string {
	h := sha256.New()
	_ = tar.NewWriter(h).AddFS(sources)
	return fmt.Sprintf("%x", h.Sum(nil))
}()

// Edition is one day's list together with what it was made from.
type Edition struct {
	kind     *kind
	Source   time.Time // the day of the release
	Digest   string    // of the release file
	Rows     []Row
	Rules    string         // of the program that made it
	Updated  time.Time      // the latest change of any record
	Records  map[string]int // by year, published and rejected
	Rejected int
	// For malware, Datadog's file and the first edition that had just this one.
	Datadog  string
	Since    time.Time
	Narrowed []string // packages of which OpenSSF's word for every version does not hold
	// For the Docker lists, by part: the last good day, why it is away today, and
	// how many tags are covered.
	Parts   map[string]time.Time
	Away    map[string]string
	Covered map[string]int

	states  map[string]string // of all records, only known while reading a release
	packed  []byte            // the list as it is published
	lines   []entry           // of a malware list, or read from a public list
	today   map[string][]Row  // of a Docker archive just read, the rows of each good part
	trouble map[string]string // and what is wrong with the others
}

func (e *Edition) byID() map[string]Row {
	rows := make(map[string]Row, len(e.Rows))
	for _, r := range e.Rows {
		rows[r.ID] = r
	}
	return rows
}

func (e *Edition) sort() {
	slices.SortFunc(e.Rows, func(a, b Row) int { return strings.Compare(a.ID, b.ID) })
}

// place is where the CVE List keeps a record.
func place(id string) string {
	number := id[len("CVE-2026-"):]
	return fmt.Sprintf("cves/%s/%sxxx/%s.json", yearOf(id), number[:len(number)-3], id)
}

func yearOf(id string) string { return id[len("CVE-"):len("CVE-2026")] }

// readRelease reads the file of one day and collects its rows.
func readRelease(k *kind, path string) (*Edition, error) {
	name := k.archive.FindStringSubmatch(filepath.Base(path))
	if name == nil {
		return nil, layout("the file must keep the name it has in the release")
	}
	source, err := time.Parse(time.DateOnly, name[1])
	if err != nil {
		return nil, layout("%v", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, f)
	if err != nil {
		return nil, err
	}
	e := &Edition{kind: k, Source: source, Digest: fmt.Sprintf("sha256:%x", hash.Sum(nil)), Rules: rules, Records: map[string]int{}, states: map[string]string{}}
	if k.malware() {
		if _, err = f.Seek(0, io.SeekStart); err == nil {
			err = e.readMalware(f, path)
		}
	} else if k.docker() {
		err = e.readDocker(f, size)
	} else {
		err = e.readJudgements(f, size)
	}
	if err != nil {
		return nil, err
	}
	e.sort()
	if k.malware() {
		e.Narrowed = e.narrow(&Edition{})
	}
	return e, nil
}

func (e *Edition) readJudgements(f io.ReaderAt, size int64) error {
	return members(f, size, func(name string, data []byte) error {
		m := recordFile.FindStringSubmatch(name)
		if m == nil && otherFile.MatchString(name) {
			return nil
		}
		if m == nil || name != place(m[1]) {
			return layout("it holds something unexpected: %q", name)
		}
		id := m[1]
		if e.states[id] != "" {
			return layout("%s is there twice", id)
		}
		r, err := readRecord(id, data, e.Source.Add(24*time.Hour))
		if err != nil {
			return err
		}
		e.Records[yearOf(id)]++
		if r.updated.After(e.Updated) {
			e.Updated = r.updated
		}
		if e.states[id] = r.state; r.state == "REJECTED" {
			e.Rejected++
		}
		if r.row != nil {
			e.Rows = append(e.Rows, *r.row)
		}
		return nil
	})
}

// entries returns the lines of the list in their order.
func (e *Edition) entries() (all []entry) {
	if e.kind.malware() {
		if e.lines == nil {
			e.settle()
		}
		return e.lines
	}
	if e.lines != nil {
		return e.lines
	}
	for _, r := range e.Rows {
		if r.Code != "R" {
			all = append(all, entry{r.ID, r.public(e.kind)})
		}
	}
	return all
}

// public is what a list says of a row that is not left out.
func (r Row) public(k *kind) string {
	says := r.Code
	if k.dockerFP() && r.Code == "Y" {
		says = r.A
	}
	if k.dockerVulns() {
		says = r.A + " " + r.B
	}
	return says
}

func (e *Edition) list() []byte {
	b := e.header(e.kind.listFormat())
	for _, l := range e.entries() {
		fmt.Fprintf(b, "%s\t%s\n", l.name, l.says)
	}
	return b.Bytes()
}

// pack returns the bytes that are published. They carry no name and no time.
func (e *Edition) pack(list []byte) []byte {
	if e.packed == nil {
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, _ = z.Write(list)
		_ = z.Close()
		e.packed = b.Bytes()
	}
	return e.packed
}

func (e *Edition) evidence() []byte {
	b := e.header(e.kind.proofFormat())
	fmt.Fprintf(b, "rules\t%s\n", e.Rules)
	if !e.kind.docker() {
		fmt.Fprintf(b, "updated\t%s\n", e.Updated.Format(time.RFC3339Nano))
	}
	for _, year := range slices.Sorted(maps.Keys(e.Records)) {
		fmt.Fprintf(b, "records\t%s\t%d\n", year, e.Records[year])
	}
	for _, name := range e.Narrowed {
		fmt.Fprintf(b, "narrowed\t%s\n", name)
	}
	for _, part := range slices.Sorted(maps.Keys(e.Away)) {
		fmt.Fprintf(b, "away\t%s\t%s\n", part, e.Away[part])
	}
	if !e.kind.malware() && !e.kind.docker() {
		fmt.Fprintf(b, "rejected\t%d\n", e.Rejected)
	}
	for _, r := range e.Rows {
		fmt.Fprintf(b, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Code, r.Date, r.A, r.B, cmp.Or(r.Why, "-"))
	}
	return b.Bytes()
}

func (e *Edition) header(format string) *bytes.Buffer {
	b := &bytes.Buffer{}
	fmt.Fprintf(b, "format\t%s\nsource\t%s\ndigest\t%s\n", format, e.Source.Format(time.DateOnly), e.Digest)
	if e.kind.malware() {
		fmt.Fprintf(b, "datadog\t%s\t%s\n", e.Datadog, e.Since.Format(time.DateOnly))
	}
	if e.kind.docker() {
		for _, part := range slices.Sorted(maps.Keys(e.Parts)) {
			fmt.Fprintf(b, "part\t%s\t%s", part, partDate(e.Parts[part]))
			if e.kind.dockerFP() {
				fmt.Fprintf(b, "\t%d", e.Covered[part])
			}
			fmt.Fprintln(b)
		}
	}
	// The notice is the last of these lines. After it a package may have any name.
	fmt.Fprintf(b, "count\t%d\nnotice\t%s\n", len(e.entries()), e.kind.notice)
	return b
}

var errBroken = errors.New("the list is damaged")

func unpack(k *kind, packed []byte) (*Edition, error) {
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBroken, err)
	}
	b, err := io.ReadAll(io.LimitReader(z, maxListSize))
	if err != nil {
		return nil, fmt.Errorf("%w: it cannot be unpacked", errBroken)
	}
	e, err := parse(k, b, (*Edition).list)
	if err == nil {
		e.packed = packed
	}
	return e, err
}

// parse reads a list or its evidence back. Written again it must give the same
// bytes, so whatever is missing, doubled or counted wrongly shows.
func parse(k *kind, b []byte, write func(*Edition) []byte) (*Edition, error) {
	broken := func(line string) (*Edition, error) { return nil, fmt.Errorf("%w: %.80q", errBroken, line) }
	e := &Edition{kind: k, Records: map[string]int{}, Parts: map[string]time.Time{}, Away: map[string]string{}, Covered: map[string]int{}}
	last, public := "", false
	for line := range strings.Lines(string(b)) {
		name, value, _ := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		f := strings.Split(value, "\t")
		end := e.Source.Add(24 * time.Hour)
		if public {
			if k.docker() {
				mark, says, ok := strings.Cut(value, " ")
				if k.dockerFP() {
					mark, says, ok = nothing, value, true
				}
				if !ok || mark != nothing && mark != "K" || !k.rowID.MatchString(name) || !k.validPublished(name, says, end) || name <= last {
					return broken(line)
				}
			} else if value != whole && !k.valid(value, doubtful) || !packageName.MatchString(name) || k.canonical(name) != name || name <= last {
				return broken(line)
			}
			last = name
			e.lines = append(e.lines, entry{name, value})
			continue
		}
		var err error
		switch name {
		case "format", "count":
		case "notice":
			if format, _, _ := strings.Cut(string(b), "\n"); (k.malware() || k.docker()) && format == "format\t"+k.listFormat() {
				public, e.lines = true, []entry{}
			}
		case "part":
			if !k.docker() || len(f) < 2 {
				return broken(line)
			}
			if e.Parts[f[0]] = (time.Time{}); f[1] != nothing {
				e.Parts[f[0]], err = time.Parse(time.DateOnly, f[1])
			}
			if k.dockerFP() && err == nil {
				e.Covered[f[0]], err = strconv.Atoi(f[len(f)-1])
			}
			if e.Parts[f[0]].After(e.Source) {
				return broken(line)
			}
		case "away":
			if e.Away[f[0]] = f[len(f)-1]; !slices.Contains(k.parts(), f[0]) || !slices.Contains([]string{notWhole, tooVague, tooFew}, f[len(f)-1]) {
				return broken(line)
			}
		case "datadog":
			e.Datadog = f[0]
			e.Since, err = time.Parse(time.DateOnly, f[len(f)-1])
			if e.Since.After(e.Source) || !digestForm.MatchString(e.Datadog) {
				return broken(line)
			}
		case "narrowed":
			if !k.malware() || !packageName.MatchString(value) || k.canonical(value) != value || len(e.Narrowed) > 0 && value <= e.Narrowed[len(e.Narrowed)-1] {
				return broken(line)
			}
			e.Narrowed = append(e.Narrowed, value)
		case "source":
			e.Source, err = time.Parse(time.DateOnly, value)
		case "digest":
			e.Digest = value
		case "rules":
			e.Rules = value
		case "updated":
			e.Updated = moment(value, end)
		case "records":
			if e.Records[f[0]], err = strconv.Atoi(f[len(f)-1]); e.Records[f[0]] < 1 || !yearForm.MatchString(f[0]) {
				return broken(line)
			}
		case "rejected":
			e.Rejected, err = strconv.Atoi(value)
		default:
			r := Row{ID: name, Code: f[0]}
			known := f[0] == "Y" || f[0] == "N" || f[0] == "U"
			if len(f) == 5 {
				if k.docker() {
					r = Row{ID: name, Code: f[0], Date: f[1], A: f[2], B: f[3], Why: strings.TrimSuffix(f[4], "-")}
				} else if r = newRow(name, f[1], f[2], f[3], strings.TrimSuffix(f[4], "-")); f[0] == "R" && !k.malware() {
					r.Code = "R"
				}
				known = r.known(k, end)
			}
			if !known || !k.rowID.MatchString(name) || name <= last {
				return broken(line)
			}
			last = name
			e.Rows = append(e.Rows, r)
		}
		if err != nil {
			return broken(line)
		}
	}
	if k.malware() && !public && e.Updated.IsZero() || !digestForm.MatchString(e.Digest) || !bytes.Equal(write(e), b) {
		return broken("its lines do not fit together")
	}
	if k.docker() && !e.dated(public) {
		return broken("the dates of its parts do not fit")
	}
	if t := e.tally(); !k.malware() && !k.docker() && (e.Updated.IsZero() != (len(e.Records) == 0) || len(e.Records) > 0 && (t.published < t.judged || e.Rejected < len(e.Rows)-t.judged)) {
		return broken("its numbers do not fit together")
	}
	return e, nil
}

// known tells whether a line of evidence says only what this kind of list can say.
func (r Row) known(k *kind, end time.Time) bool {
	if k.docker() {
		return r.validDocker(k, end)
	}
	dated := !moment(r.Date, end).IsZero()
	if !k.malware() {
		return dated && autoWords[r.A] && impactWords[r.B] && (r.Why == "" || slices.Contains(reasons, r.Why))
	}
	if name, ok := strings.CutPrefix(r.ID, datadog); ok {
		dated = r.Date == nothing && k.canonical(name) == r.A
	}
	quiet := !r.since().IsZero() && r.since().Before(end)
	return dated && (r.Why == "" || quiet || r.B == unknown && (r.Why == "form" || r.Why == "part")) && packageName.MatchString(r.A) && k.canonical(r.A) == r.A &&
		(r.B == unknown || r.B == nothing || r.B == harmless || k.valid(r.B, whole))
}

// load reads an edition from its folder. The evidence must give exactly the list.
func load(k *kind, dir string) (*Edition, error) {
	proof, err := os.ReadFile(filepath.Join(dir, k.evidenceFile()))
	if err != nil {
		return nil, err
	}
	e, err := parse(k, proof, (*Edition).evidence)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k.evidenceFile(), err)
	}
	packed, err := os.ReadFile(filepath.Join(dir, k.listFile()))
	if err != nil {
		return nil, err
	}
	list, err := unpack(k, packed)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k.listFile(), err)
	}
	// The packed bytes may come from another version of Go, so the contents count.
	if !bytes.Equal(list.list(), e.list()) {
		return nil, fmt.Errorf("%w: %s and %s differ", errBroken, k.listFile(), k.evidenceFile())
	}
	e.packed = packed
	return e, nil
}

// save writes both files, reads them back and only then gives the folder its
// name. A run that stops early leaves nothing under that name, and an edition
// that is there already stays as it is.
func (e *Edition) save(dir string) error {
	part, err := os.MkdirTemp(filepath.Dir(dir), ".unfinished-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(part)
	if err := errors.Join(os.WriteFile(filepath.Join(part, e.kind.listFile()), e.pack(e.list()), 0o644),
		os.WriteFile(filepath.Join(part, e.kind.evidenceFile()), e.evidence(), 0o644)); err != nil {
		return err
	}
	if _, err := load(e.kind, part); err != nil {
		return err
	}
	return os.Rename(part, dir)
}
