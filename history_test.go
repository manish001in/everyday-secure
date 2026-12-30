package main

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// told is what a source shows for one row on one day. That the row is not there
// is told by an empty about.
type told struct {
	about, says, name string
	date              int
}

const (
	odd   = "a field nobody knows"
	mess  = "a form nobody can read"
	empty = "only the placeholder"
)

func (w told) names(part string) bool { return slices.Contains(strings.Fields(w.says), part) }

func (w told) accuses() bool { return !slices.Contains([]string{"", odd, mess, empty}, w.says) }

// heard is the last word of a source on one row, by the plain rules of DESIGN.md.
type heard struct {
	told
	quiet int // the first day without a word, or -1
}

func (h heard) hear(w told, day int) heard {
	shown := w.about != "" && w.date >= h.date
	if shown && !(h.accuses() && (w.says == mess || w.says == empty)) {
		if h.date == 0 && w.says == whole && h.accuses() { // Datadog's null after versions
			w.says = strings.Join(slices.Compact(slices.Sorted(slices.Values(append(strings.Fields(h.says), whole)))), " ")
		}
		return heard{w, -1}
	}
	if h.quiet < 0 {
		h.quiet = day
	}
	if shown {
		h.date = w.date
	}
	if day-h.quiet >= 7 {
		if shown {
			return heard{w, -1}
		}
		h.says = ""
	}
	return h
}

// covers tells whether an entry accuses at least what another one does.
func covers(entry, other string) bool {
	return entry == whole || !slices.ContainsFunc(strings.Fields(other), func(p string) bool {
		return p != doubtful && !slices.Contains(strings.Fields(entry), p)
	})
}

// This is the class test for editions that follow each other. Two records of
// OpenSSF and two spellings at Datadog say, correct, withdraw, garble, move,
// repeat and drop things in any order. Days are missed, runs are repeated and
// refused in between. Every edition is made by both readers and held against the
// plain history of what the sources said.
func TestEveryEditionFollowsFromWhatTheSourcesSaid(t *testing.T) {
	seeds, packages, editions := uint64(6), 60, 24
	seen := map[string]int{}
	for seed := range seeds {
		k := []*kind{&npm, &pypi}[seed%2]
		random := rand.New(rand.NewPCG(seed, 7))
		chance := func(percent int) bool { return random.IntN(100) < percent }
		ours := []told{{about: ranges(k, every), says: whole}, {about: ranges(k, every), says: whole}, {about: `,"versions":["1.0.0"]`, says: "1.0.0"},
			{about: `,"versions":["2.0.0","1.0.0"]`, says: "1.0.0 2.0.0"}, {about: ranges(k, `{"introduced":"1.0"},{"fixed":"2.0"}`), says: ">=1.0,<2.0"},
			{about: ranges(k, every) + `,"database_specific":{"new":1}`, says: odd}, {about: `,"versions":[1]`, says: mess}, {about: "back"}, {}, {}}
		theirs := []told{{about: "null", says: whole}, {about: `["1.0.0"]`, says: "1.0.0"}, {about: `["3.0.0","2.0.0"]`, says: "2.0.0 3.0.0"}, {about: "7", says: mess}, {}, {}}
		if k == &npm {
			ours = append(ours, told{about: `,"versions":["0.0.1-security"]`, says: empty})
			theirs = append(theirs, told{}) // Datadog's placeholder is the same as no word
		}
		const rows = 4 // of each package: two records, two spellings
		now, past := make([][rows]told, packages), make([][rows][]told, packages)
		known := make([][rows]heard, packages)
		newest := map[string]int{} // the last date of each record, not by the rules but as it was shown
		narrowed := map[string]bool{}
		last, entries, day := "-first", map[string]string{}, 0
		for edition := range editions {
			files := []file{mal(k, "MAL-2026-1", "newest", dayOf(day).Format(time.RFC3339), ranges(k, every), "")}
			manifest := others()
			rowsOf := map[string][]heard{}
			fresh := map[string]bool{}
			for i := range packages {
				spellings := []string{fmt.Sprintf("made-up-%d", i), fmt.Sprintf("Made.Up_%d", i)}
				for j := range rows {
					w := &now[i][j]
					if chance(25) {
						before := *w
						if *w = theirs[random.IntN(len(theirs))]; j < 2 {
							*w = ours[random.IntN(len(ours))]
							w.date = before.date
							if w.date == 0 || !chance(25) {
								w.date++
							}
							w.name = spellings[0]
							if chance(10) {
								w.name = fmt.Sprintf("made-up-%d", random.IntN(packages))
							}
							w.name = k.canonical(w.name)
						} else {
							w.name = k.canonical(spellings[j-2])
						}
						past[i][j] = append(past[i][j], *w)
					}
					shown := *w
					if j < 2 && len(past[i][j]) > 0 && chance(8) { // an older copy
						shown = past[i][j][random.IntN(len(past[i][j]))]
						seen["older copies"]++
					}
					if shown.about != "" && j < 2 {
						about, more := shown.about, ""
						if about == "back" {
							about, more = ranges(k, every), `"withdrawn":"2026-12-02T00:00:00Z",`
						}
						id := fmt.Sprintf("MAL-2026-%d", 100+2*i+j)
						if (shown.says == mess || shown.says == empty) && shown.date > newest[id] && known[i][j].accuses() {
							seen["newer, not readable"]++
						}
						newest[id] = max(newest[id], shown.date)
						files = append(files, mal(k, id, shown.name, today.AddDate(0, 0, shown.date-100).Format(time.RFC3339), about, more))
					} else if shown.about != "" {
						manifest = append(manifest, fmt.Sprintf("%q:%s", spellings[j-2], shown.about))
					}
					old := known[i][j]
					next := old.hear(shown, day)
					if old.name == "" {
						if next = (heard{}); shown.about != "" {
							next = heard{shown, -1}
						}
					}
					if next.quiet < 0 && next.names(whole) && !(old.names(whole) && old.name == next.name) && (j > 1 || next.date > old.date || old.name == "") {
						fresh[next.name] = true
					}
					if next.quiet >= 0 && next.says == "" && old.says != "" {
						seen["expired"]++
					}
					known[i][j] = next
					rowsOf[next.name] = append(rowsOf[next.name], next)
				}
			}
			dir, err := publish(t, k, offer(t, k, dayOf(day), files, manifest...), last)
			if err != nil && exitCode(err) != 6 {
				t.Fatal(seed, edition, err)
			}
			is := said(t, k, dir)
			e, err := load(k, dir)
			if err != nil {
				t.Fatal(err)
			}
			for id, row := range e.byID() {
				if date, ok := newest[id]; ok && !row.at().Equal(today.AddDate(0, 0, date-100)) {
					t.Errorf("seed %d, edition %d, %s: the date is %s, but day %d was seen", seed, edition, id, row.Date, date)
				}
			}
			less := 0
			for name := range entries {
				if !covers(is[name], entries[name]) {
					less++
				}
			}
			if out := lastWords(t, k, dir, last); last != "-first" && !strings.Contains(out, fmt.Sprintf(" %d say less", less)) {
				t.Errorf("seed %d, edition %d: %d say less, but %q", seed, edition, less, out)
			}
			for name, all := range rowsOf {
				if name == "" {
					continue
				}
				claimed, limited, unsure := false, false, false
				var parts []string
				for _, h := range all {
					theirs := h.date == 0
					claimed = claimed || !theirs && h.names(whole)
					limited = limited || theirs && h.accuses() && !h.names(whole)
					unsure = unsure || h.says == odd || h.says == mess || theirs && h.names(whole)
					if h.accuses() {
						parts = append(parts, strings.Fields(h.says)...)
					}
				}
				narrowed[name] = narrowed[name] && !fresh[name] || claimed && limited
				parts = slices.DeleteFunc(parts, func(p string) bool { return p == whole })
				if unsure || claimed && !limited {
					parts = append(parts, doubtful)
				}
				slices.Sort(parts)
				want := strings.Join(slices.Compact(parts), " ")
				if claimed && !narrowed[name] {
					want = whole
				}
				if is[name] != want {
					t.Errorf("seed %d, edition %d, %s: %q, want %q from %+v", seed, edition, name, is[name], want, all)
				}
				// Nothing is accused of more unless a source shows just that today.
				if edition > 0 && !covers(entries[name], is[name]) {
					seen["more"]++
					for _, part := range strings.Fields(is[name]) {
						if part != doubtful && !covers(entries[name], part) && !slices.ContainsFunc(all, func(h heard) bool { return h.quiet < 0 && h.names(part) }) {
							t.Errorf("seed %d, edition %d, %s: nobody says %s today", seed, edition, name, part)
						}
					}
				}
				if narrowed[name] && claimed && !limited {
					seen["narrowed without versions"]++
				}
			}
			seen["less"] += less
			last, entries = dir, is
			// Neither the same day again nor a refused edition changes anything.
			if chance(20) {
				if _, err := publish(t, k, offer(t, k, dayOf(day), nil), last); !errors.Is(err, errNothing) {
					t.Error("a second edition of one day:", err)
				}
				if _, err := publish(t, k, offer(t, k, dayOf(day+1), []file{{"nobody knows", "{}"}}), last); !errors.Is(err, errRefused) {
					t.Error("not refused:", err)
				}
			}
			if day++; chance(15) {
				day += 1 + random.IntN(3)
			}
		}
	}
	t.Log(seen)
	for _, what := range []string{"more", "less", "expired", "older copies", "newer, not readable", "narrowed without versions"} {
		if seen[what] < 50 {
			t.Errorf("%q came only %d times", what, seen[what])
		}
	}
}

// lastWords is what check says about an edition.
func lastWords(t *testing.T, k *kind, dir, last string) string {
	t.Helper()
	e, err := load(k, dir)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	_ = run([]string{"check", "-list", k.name, "-last", last, dir}, nowhere, e.Source.Add(4*time.Hour), io.Writer(&out))
	return out.String()
}
