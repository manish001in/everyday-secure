package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	kev = "kev" // the part that is no app: CISA's catalogue

	maxAnswer = 64 << 20
	maxPages  = 100
	recheck   = 20  // so many of the newest tags are asked for again each day
	catchUp   = 300 // and so many that were never fetched
)

var errGone = fmt.Errorf("%w: not there", errAway)

// answer is what a source said to one question, and a file in the archive.
type answer struct {
	Day    string          `json:"day"`
	Asked  string          `json:"asked"`
	Link   string          `json:"link,omitempty"`
	Digest string          `json:"digest,omitempty"`
	Body   json.RawMessage `json:"body"`
}

// asker gets the answers for one part, from the network or from an archive.
// Everything that reads a part goes through it, so both are judged alike.
type asker struct {
	ask func(question string) (answer, error)
	// want tells whether to ask for a single tag, the i-th newest one.
	want func(i int, tag, question string) bool
}

func away(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errAway}, args...)...)
}

// chain asks for page after page until read finds no next one.
func (a asker) chain(question string, read func(answer) (next string, err error)) error {
	asked := map[string]bool{}
	for question != "" {
		if asked[question] || len(asked) == maxPages {
			return away("its pages do not end: %s", question)
		}
		asked[question] = true
		ans, err := a.ask(question)
		if err != nil {
			return err
		}
		if question, err = read(ans); err != nil {
			return err
		}
	}
	return nil
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// follow makes the next question from an address in an answer. It never leaves
// the place that was asked.
func (ans answer) follow(next string) (string, error) {
	here, _, _ := strings.Cut(ans.Asked, "?")
	base, err := url.Parse(strings.TrimPrefix(here, "GET "))
	if err != nil {
		return "", away("%v", err)
	}
	to, err := base.Parse(next)
	if err != nil || !strings.HasPrefix("GET "+to.String(), here+"?") {
		return "", away("its next page is somewhere else: %q", next)
	}
	return "GET " + to.String(), nil
}

// web asks the network, one question after the other.
type web struct {
	client *http.Client
	pace   map[string]time.Duration // between two questions to a host
	last   map[string]time.Time
	closed map[string]bool // hosts that had enough of us
	passes map[string]pass // GHCR's, which it gives to everybody
}

type pass struct {
	token string
	at    time.Time
}

func newWeb(client *http.Client, pace map[string]time.Duration) *web {
	c := *client
	c.CheckRedirect = func(to *http.Request, via []*http.Request) error {
		if len(via) >= 5 || to.URL.Scheme != via[0].URL.Scheme || to.URL.Host != via[0].URL.Host {
			return errors.New("it leads somewhere else")
		}
		return nil
	}
	return &web{client: &c, pace: pace, last: map[string]time.Time{}, closed: map[string]bool{}, passes: map[string]pass{}}
}

// Without a key NVD allows five questions in 30 seconds.
var politePace = map[string]time.Duration{
	"api.github.com":        time.Second,
	"services.nvd.nist.gov": 6500 * time.Millisecond, "hub.docker.com": 120 * time.Millisecond,
	"quay.io": 120 * time.Millisecond, "ghcr.io": 50 * time.Millisecond, "api.osv.dev": 100 * time.Millisecond,
}

func (w *web) ask(ctx context.Context, question string) (ans answer, err error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	method, rest, _ := strings.Cut(question, " ")
	address, body, _ := strings.Cut(rest, " ")
	req, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
	if err != nil {
		return ans, away("%v", err)
	}
	host := req.URL.Host
	req.Header.Set("User-Agent", "risklist")
	if token := os.Getenv("GITHUB_TOKEN"); host == "api.github.com" && token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if repo, _, ok := strings.Cut(strings.TrimPrefix(req.URL.Path, "/v2/"), "/tags/list"); host == "ghcr.io" && req.URL.Path != "/token" {
		if !ok {
			repo, _, _ = strings.Cut(repo, "/manifests/")
		}
		if time.Since(w.passes[repo].at) > 2*time.Minute {
			given, err := w.ask(ctx, "GET https://ghcr.io/token?scope=repository:"+repo+":pull")
			var it struct{ Token string }
			if err != nil || json.Unmarshal(given.Body, &it) != nil || it.Token == "" {
				return ans, away("GHCR gives no pass for %s: %v", repo, err)
			}
			w.passes[repo] = pass{it.Token, time.Now()}
		}
		req.Header.Set("Authorization", "Bearer "+w.passes[repo].token)
		req.Header.Set("Accept", "application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json")
	}
	if w.closed[host] {
		return ans, away("%s answered before that there were too many questions", host)
	}
	time.Sleep(w.pace[host] - time.Since(w.last[host]))
	defer func() { w.last[host] = time.Now() }()
	resp, err := w.client.Do(req)
	if err != nil {
		return ans, away("%v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return ans, errGone
	case resp.StatusCode != http.StatusOK:
		w.closed[host] = resp.StatusCode == http.StatusTooManyRequests
		return ans, away("%s answered %s", host, resp.Status)
	case err != nil || len(data) > maxAnswer:
		return ans, away("%s sent %d bytes that are no whole answer", host, len(data))
	}
	return answer{Asked: question, Link: resp.Header.Get("Link"), Digest: resp.Header.Get("Docker-Content-Digest"), Body: data}, nil
}

// fetchDocker asks everything that a day must hold and keeps the answers. What
// did not come is missing in the archive, and there the part is away.
func (k *kind) fetchDocker(ctx context.Context, last *Edition, dir string, now time.Time, out io.Writer) (string, error) {
	day := now.UTC().Truncate(24 * time.Hour)
	if err := follows(last, day, ""); err != nil {
		return "", err
	}
	path := filepath.Join(dir, day.Format(time.DateOnly)+"_"+k.name+".zip")
	f, err := os.Create(path + ".part")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	z, w, good := zip.NewWriter(f), cmp.Or(k.web, newWeb(http.DefaultClient, politePace)), 0
	had := last.tags()
	for _, part := range k.parts() {
		n, left := 0, catchUp
		_, err := k.readPart(part, day, asker{
			ask: func(question string) (answer, error) {
				ans, err := w.ask(ctx, question)
				if err != nil {
					return ans, err
				}
				n++
				ans.Day = day.Format(time.DateOnly)
				raw, err := json.Marshal(ans)
				if err != nil {
					return ans, err
				}
				member, err := z.Create(fmt.Sprintf("%s/%04d.json", part, n))
				if err == nil {
					_, err = io.Copy(member, bytes.NewReader(raw))
				}
				return ans, err
			},
			want: func(i int, tag, _ string) bool {
				if i >= recheck && !had[tag] {
					left--
				}
				return i < recheck || !had[tag] && left >= 0
			},
		})
		if err != nil {
			_, _ = fmt.Fprintf(out, "%s is away: %v\n", part, err)
		} else {
			good++
		}
	}
	if err := errors.Join(z.Close(), f.Close()); err != nil {
		return "", err
	}
	if good == 0 {
		return "", away("nothing came whole")
	}
	return path, os.Rename(f.Name(), path)
}

// readDocker reads the archive of a day, one part after the other.
func (e *Edition) readDocker(archive io.ReaderAt, size int64) error {
	z, err := zip.NewReader(archive, size)
	if err != nil {
		return layout("%v", err)
	}
	files, seen := map[string][]*zip.File{}, map[string]bool{}
	for _, f := range z.File {
		part, _, _ := strings.Cut(f.Name, "/")
		if m := answerFile.FindStringSubmatch(f.Name); m == nil || seen[f.Name] || appNamed[part] == nil && (part != kev || !e.kind.dockerVulns()) {
			return layout("it holds something unexpected, or twice: %q", f.Name)
		}
		seen[f.Name] = true
		files[part] = append(files[part], f)
	}
	e.today, e.trouble = map[string][]Row{}, map[string]string{}
	for _, part := range e.kind.parts() {
		if rows, err := e.kind.replay(part, e.Source, files[part]); err != nil {
			e.trouble[part] = err.Error()
		} else {
			e.today[part] = rows
		}
	}
	e.joinDocker(&Edition{})
	return nil
}

var answerFile = regexp.MustCompile(`^[a-z0-9-]+/[0-9]{4}\.json$`)

// replay reads a part from its answers in the archive.
func (k *kind) replay(part string, day time.Time, files []*zip.File) ([]Row, error) {
	answers := map[string]answer{}
	for _, f := range files {
		var ans answer
		in, err := f.Open()
		if err != nil {
			return nil, away("%s: %v", f.Name, err)
		}
		raw, err := io.ReadAll(io.LimitReader(in, 2*maxAnswer)) // to the end, so that its checksum counts
		err = errors.Join(err, in.Close(), json.Unmarshal(raw, &ans))
		if _, twice := answers[ans.Asked]; err != nil || twice || ans.Day != day.Format(time.DateOnly) {
			return nil, away("%s cannot be read, is there twice or is of another day: %v", f.Name, err)
		}
		answers[ans.Asked] = ans
	}
	used := map[string]bool{}
	rows, err := k.readPart(part, day, asker{
		ask: func(question string) (answer, error) {
			ans, ok := answers[question]
			if !ok {
				return ans, away("no answer to %s", question)
			}
			used[question] = true
			return ans, nil
		},
		want: func(_ int, _, question string) bool { _, ok := answers[question]; return ok },
	})
	if err == nil && len(used) != len(answers) {
		err = away("%d answers that nobody asked for", len(answers)-len(used))
	}
	return rows, err
}
