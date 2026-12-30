package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What a judgement must say about itself before its answers are believed.
const (
	cisa     = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
	cisaName = "CISA-ADP"
	version  = "2.0.3" // of the questions and of what the answers mean
	role     = "CISA Coordinator"
)

// notJudgements are the other kinds of data CISA has put into its part so far.
var notJudgements = map[string]bool{"kev": true, "Red Hat severity rating": true}

var (
	autoWords   = map[string]bool{"yes": true, "no": true, unknown: true}
	impactWords = map[string]bool{"total": true, "partial": true, unknown: true}
)

const disagreement = "disagreement"

// reasons are all words for why a row has no definite letter. The first six are
// about the judgement itself, the others about what the release shows of it.
var reasons = []string{"form", "version", "role", "question", "date", disagreement, "older", "vanished", "missing", "rejected", "part"}

// Row is the newest judgement by CISA ever seen for one hole, or the newest
// state of one record about malware. It is definite only while the release shows
// just that.
type Row struct {
	ID, Code string // Y, N, U, or R for a record that is rejected, withdrawn or empty
	Date     string
	// What it says: whether the attack can be automated, and the impact. For
	// malware: the package, and its versions. What nobody could read so far is
	// unknown.
	A, B string
	Why  string // empty for a definite letter
}

// newRow turns two answers into their letter, unless something speaks against it.
func newRow(id, date, a, b, why string) Row {
	code := "U"
	switch {
	case malwareRow.MatchString(id): // why is only since when its source is silent
		if code = "Y"; b == nothing || b == harmless {
			code = "R"
		} else if b == unknown {
			code, why = "U", cmp.Or(why, "form")
		}
	case why != "":
	case a == "yes" && b == "total":
		code = "Y"
	case a == "no" || b == "partial":
		code = "N"
	default:
		why = "question"
	}
	return Row{id, code, date, a, b, why}
}

// join returns what two judgements of one moment say together. An unknown answer
// contradicts nobody. Two different known ones do, and that stays.
func (r Row) join(o Row) Row {
	differ := func(a, b string) bool { return a != b && a != unknown && b != unknown }
	if r.Why == disagreement || o.Why == disagreement || differ(r.A, o.A) || differ(r.B, o.B) {
		return newRow(r.ID, r.Date, unknown, unknown, disagreement)
	}
	if r.A == unknown {
		r.A = o.A
	}
	if r.B == unknown {
		r.B = o.B
	}
	return newRow(r.ID, r.Date, r.A, r.B, max(r.Why, o.Why))
}

var errTwice = errors.New("a name is there twice")

// object reads names exactly as written. Go's own reading into a struct takes
// "ID" for "id", and the last of two equal names without a word.
func object(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("something else stands where an object should")
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		name, _ := t.(string)
		if _, ok := m[name]; ok {
			return nil, fmt.Errorf("%w: %q", errTwice, name)
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		m[name] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("something follows the end")
	}
	return m, nil
}

// reader keeps the first thing that went wrong, so that a record can be read
// in one go and be judged at the end.
type reader struct{ err error }

func (r *reader) object(raw json.RawMessage) map[string]json.RawMessage {
	m, err := object(raw)
	if r.err == nil || errors.Is(err, errTwice) { // this one always counts
		r.err = err
	}
	return m
}

func (r *reader) list(raw json.RawMessage) (v []json.RawMessage) { r.optional(raw, &v); return v }
func (r *reader) text(raw json.RawMessage) (v string)            { r.optional(raw, &v); return v }

// optional reads a value that may be missing, but not of another kind.
func (r *reader) optional(raw json.RawMessage, v any) {
	if raw != nil {
		r.err = cmp.Or(r.err, json.Unmarshal(raw, v))
	}
}

// record is what the list needs of one record.
type record struct {
	state   string
	updated time.Time // zero if it has no date to believe
	row     *Row      // only if it is published and CISA has judged it
}

// readRecord reads one record. Dates from end on are not believed.
func readRecord(id string, data []byte, end time.Time) (record, error) {
	r := &reader{}
	top := r.object(data)
	meta := r.object(top["cveMetadata"])
	rec := record{state: r.text(meta["state"])}
	if own := r.text(meta["cveId"]); r.err == nil && own != id {
		r.err = fmt.Errorf("it is a record of %q", own)
	}
	rec.updated = moment(r.text(meta["dateUpdated"]), end)
	switch {
	case r.err != nil || rec.state == "REJECTED":
	case rec.state != "PUBLISHED":
		r.err = fmt.Errorf("its state is %q", rec.state)
	default:
		var all []Row
		for _, part := range r.list(r.object(top["containers"])["adp"]) {
			all = append(all, r.judgements(id, part, end)...)
		}
		if all != nil {
			row := newest(all, end.Add(-24*time.Hour))
			rec.row = &row
		}
	}
	if r.err != nil {
		return rec, refuse("record", "%s cannot be read: %v", id, r.err)
	}
	return rec, nil
}

// Both readers must agree on what a date is, so it has microseconds at most.
var dateForm = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$`)

// moment reads a date. One that is missing or not before end is the zero time.
func moment(date string, end time.Time) time.Time {
	at, err := time.Parse(time.RFC3339, date)
	if err != nil || !dateForm.MatchString(date) || !at.Before(end) {
		return time.Time{}
	}
	return at
}

// newest picks the judgement that decides, whether it was understood or not.
// One without a date is taken for as new as any other, and at least for as new
// as the day of the release.
func newest(all []Row, day time.Time) Row {
	best := slices.MaxFunc(all, func(a, b Row) int { return a.at().Compare(b.at()) })
	if best.at().Before(day) && slices.ContainsFunc(all, func(j Row) bool { return j.Date == "" }) {
		best = Row{Date: day.Format(time.RFC3339)}
	}
	for _, j := range all {
		if j.Date != "" && !j.at().Equal(best.at()) {
			continue
		}
		if j.Date = best.Date; best.ID != "" {
			j = best.join(j)
		}
		best = j
	}
	return best
}

// judgements returns all judgements in one part of a record that is CISA's or
// says so, also those that cannot be understood.
func (r *reader) judgements(id string, raw json.RawMessage, end time.Time) (all []Row) {
	part := r.object(raw)
	provider := r.object(part["providerMetadata"])
	org, name := r.text(provider["orgId"]), r.text(provider["shortName"])
	if org != cisa && name != cisaName {
		return nil
	}
	for _, metric := range r.list(part["metrics"]) {
		for key, raw := range r.object(metric) {
			if strings.HasPrefix(key, "cvssV") || key == "format" || key == "scenarios" {
				continue
			}
			var other map[string]json.RawMessage
			if key == "other" {
				other = r.object(raw)
			}
			kind := r.text(other["type"])
			if !notJudgements[kind] {
				all = append(all, r.judgement(id, other["content"], kind == "ssvc" && org == cisa && name == cisaName, end))
			}
		}
	}
	return all
}

// judgement reads one judgement. Whatever it does not recognise stays unknown.
// Only a name given twice makes the record unreadable.
func (r *reader) judgement(id string, raw json.RawMessage, recognised bool, end time.Time) Row {
	c := &reader{}
	content := c.object(raw)
	date := c.text(content["timestamp"])
	if moment(date, end).IsZero() {
		date = ""
	}
	answers := map[string]string{}
	for _, option := range c.list(content["options"]) {
		for question, answer := range c.object(option) {
			if _, again := answers[question]; again {
				answers[question] = unknown
			} else {
				answers[question] = c.text(answer)
			}
		}
	}
	if errors.Is(c.err, errTwice) {
		r.err = cmp.Or(r.err, c.err)
	}
	why, auto, impact := "", answers["Automatable"], answers["Technical Impact"]
	switch {
	case !recognised || c.text(content["id"]) != id:
		why = "form"
	case c.text(content["version"]) != version:
		why = "version"
	case c.text(content["role"]) != role:
		why = "role"
	case date == "":
		why = "date"
	case c.err != nil:
		why = "form"
	}
	if why != "" || !autoWords[auto] {
		auto = unknown
	}
	if why != "" || !impactWords[impact] {
		impact = unknown
	}
	return newRow(id, date, auto, impact, why)
}
