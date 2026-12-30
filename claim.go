package main

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What is said of the versions of a package is a text: these words, or versions
// and spans, sorted and with a blank between them.
const (
	whole    = "*"             // every version
	doubtful = "?"             // and something that is not known
	unknown  = "unknown"       // nobody could read it
	nothing  = "-"             // the source took it back, or fell silent
	harmless = "(placeholder)" // the source names only npm's placeholder
)

// span is a range of versions. Without from it has no beginning, without to no end.
type span struct {
	from, to    string
	after, last bool // after: > (from excluded); last: <= (to included)
}

var (
	versionForm  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_!-]*$`)
	plainVersion = regexp.MustCompile(`^[0-9]{1,18}(\.[0-9]{1,18})*$`)
	spanForm     = regexp.MustCompile(`^(?:(>=?)([^,<=]+))?,?(?:(<=?)([^,<=]+))?$`)
	placeholder  = regexp.MustCompile(`^0\.0\.1-security(\.[0-9]+)?$`)
)

func isVersion(text string) bool { return versionForm.MatchString(text) && text != unknown }

// order compares two versions, if plain numbers prove it. Zeros at the end do
// not count.
func order(a, b string) (int, bool) {
	if !plainVersion.MatchString(a) || !plainVersion.MatchString(b) {
		return 0, false
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(x), len(y)) {
		var n [2]int
		for j, parts := range [][]string{x, y} {
			if i < len(parts) {
				n[j], _ = strconv.Atoi(parts[i])
			}
		}
		if n[0] != n[1] {
			return cmp.Compare(n[0], n[1]), true
		}
	}
	return 0, true
}

// proved tells whether the span has its ends in the right order for certain.
func (s span) proved() bool {
	if s.from == "" || s.to == "" {
		return s.from != "" || plainVersion.MatchString(s.to)
	}
	c, ok := order(s.from, s.to)
	return ok && (c < 0 || c == 0 && !s.after && s.last)
}

func (s span) String() string {
	var ends []string
	if s.from != "" {
		ends = append(ends, map[bool]string{false: ">=", true: ">"}[s.after]+s.from)
	}
	if s.last {
		ends = append(ends, "<="+s.to)
	} else if s.to != "" {
		ends = append(ends, "<"+s.to)
	}
	return strings.Join(ends, ",")
}

// isPart tells whether a text is one version or one span, as String writes it.
func isPart(text string) bool {
	if isVersion(text) {
		return true
	}
	m := spanForm.FindStringSubmatch(text)
	if m == nil || m[1] == ">" || m[2] == "0" || m[2] != "" && !isVersion(m[2]) {
		return false
	}
	s := span{from: m[2], to: m[4], last: m[3] == "<="}
	return s.proved() && s.String() == text
}

// text joins parts. npm's placeholders are no malware, whoever lists them.
func (k *kind) text(parts []string) string {
	if k == &npm {
		parts = slices.DeleteFunc(parts, placeholder.MatchString)
	}
	slices.Sort(parts)
	return cmp.Or(strings.Join(slices.Compact(parts), " "), harmless)
}

// valid tells whether a text is made of such parts, or of this word, and written
// in the one right way.
func (k *kind) valid(text, word string) bool {
	parts := strings.Fields(text)
	return !slices.ContainsFunc(parts, func(p string) bool { return p != word && !isPart(p) }) && k.text(parts) == text
}
