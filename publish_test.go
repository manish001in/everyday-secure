package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// asProgram lets this test binary stand in for the program, with the small
// lists of the tests and a clock of its own.
const asProgram = "RISKLIST_TEST_CLOCK"

// remote is a repository on this disk with a branch "lists", and a clone of it.
type remote struct {
	t          *testing.T
	bare, here string
}

func (r remote) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = r.here
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatal(args, err)
	}
	return strings.TrimSpace(string(out))
}

func (r remote) tip() string {
	return strings.Fields(r.git("ls-remote", "origin", "refs/heads/lists"))[0]
}

// source is the day of a list as it is published now.
func (r remote) source(k *kind) string {
	r.t.Helper()
	r.git("fetch", "--quiet", "origin", "refs/heads/lists")
	_, rest, _ := strings.Cut(r.git("show", "FETCH_HEAD:"+k.evidenceFile()), "\nsource\t")
	return rest[:len(time.DateOnly)]
}

// publish runs publish.sh the way the workflow does, on a day of its own.
func (r remote) publish(k *kind, edition string, day time.Time, program string) (int, string) {
	script, _ := filepath.Abs("publish.sh")
	cmd := exec.Command(script, program, k.name, edition)
	cmd.Dir = r.here
	cmd.Env = append(os.Environ(), asProgram+"="+day.Add(4*time.Hour).Format(time.RFC3339))
	out, err := cmd.CombinedOutput()
	var failed *exec.ExitError
	if err != nil && !errors.As(err, &failed) {
		r.t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

func TestTheBranchHoldsTheLastEditionOfEachList(t *testing.T) {
	for name, value := range map[string]string{"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_SYSTEM": os.DevNull, "GIT_AUTHOR_NAME": "test",
		"GIT_AUTHOR_EMAIL": "test@localhost", "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@localhost"} {
		t.Setenv(name, value)
	}
	self, _ := os.Executable()
	// Editions of three days for every list.
	editions := map[*kind][]string{}
	for i := range 3 {
		dir := filepath.Join(t.TempDir(), "edition")
		if err := big(dayOf(i), 100).save(dir); err != nil {
			t.Fatal(err)
		}
		editions[&risk] = append(editions[&risk], dir)
	}
	for _, k := range []*kind{&npm, &pypi} {
		last := "-first"
		for i := range 3 {
			dir, err := publish(t, k, offer(t, k, dayOf(i), nil), last)
			if err != nil {
				t.Fatal(err)
			}
			editions[k], last = append(editions[k], dir), dir
		}
	}
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf(`"gone-%d":["1.0.0"]`, i))
	}
	many, err := publish(t, &npm, offer(t, &npm, today, nil, names...), "-first")
	if err != nil {
		t.Fatal(err)
	}
	start := func(t *testing.T) remote {
		dir := t.TempDir()
		r := remote{t, filepath.Join(dir, "bare"), filepath.Join(dir, "here")}
		if err := os.Mkdir(r.here, 0o700); err != nil {
			t.Fatal(err)
		}
		r.git("init", "--quiet", "--bare", r.bare)
		r.git("init", "--quiet", "--initial-branch=lists")
		r.git("remote", "add", "origin", "file://"+r.bare)
		for _, days := range editions {
			if err := os.CopyFS(r.here, os.DirFS(days[0])); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(r.here, "SOURCES.md"), []byte("terms"), 0o600); err != nil {
			t.Fatal(err)
		}
		r.git("add", ".")
		r.git("commit", "--quiet", "-m", "first")
		r.git("push", "--quiet", "origin", "lists")
		return r
	}
	expect := func(r remote, days string) {
		r.t.Helper()
		if got := r.source(&risk)[8:] + " " + r.source(&npm)[8:] + " " + r.source(&pypi)[8:]; got != days {
			r.t.Errorf("published are %s, want %s", got, days)
		}
		if n := r.git("rev-list", "--count", "FETCH_HEAD"); n != "1" {
			r.t.Error("the branch has a history of", n)
		}
		if files := r.git("ls-tree", "--name-only", "FETCH_HEAD"); len(strings.Fields(files)) != 7 {
			r.t.Error("the branch holds", files)
		}
	}
	// between makes a program that lets somebody else publish after its check.
	between := func(r remote, k *kind, edition string, day time.Time) string {
		once := filepath.Join(t.TempDir(), "once")
		script, _ := filepath.Abs("publish.sh")
		text := `#!/bin/sh
"` + self + `" "$@" || exit $?
if [ ! -e "` + once + `" ]; then
  : > "` + once + `"
  unset GIT_INDEX_FILE
  ` + asProgram + `="` + day.Add(5*time.Hour).Format(time.RFC3339) + `" "` + script + `" "` + self + `" ` + k.name + ` "` + edition + `" >/dev/null || exit 99
fi
`
		path := filepath.Join(t.TempDir(), "program")
		if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("one after the other", func(t *testing.T) {
		r := start(t)
		for i, k := range []*kind{&risk, &npm, &pypi} {
			if code, out := r.publish(k, editions[k][1], dayOf(1), self); code != 0 {
				t.Error(out)
			}
			expect(r, []string{"29 28 28", "29 29 28", "29 29 29"}[i])
		}
	})
	t.Run("two runs on one day", func(t *testing.T) {
		r := start(t)
		r.publish(&npm, editions[&npm][1], dayOf(1), self)
		tip := r.tip()
		if code, out := r.publish(&npm, editions[&npm][1], dayOf(1), self); code != 0 || r.tip() != tip {
			t.Error("the second run changed something:", code, out)
		}
	})
	t.Run("an old run repeated", func(t *testing.T) {
		r := start(t)
		for i := 1; i < 3; i++ {
			for k := range editions {
				if code, out := r.publish(k, editions[k][i], dayOf(i), self); code != 0 {
					t.Fatal(out)
				}
			}
		}
		tip := r.tip()
		for k := range editions {
			if code, out := r.publish(k, editions[k][1], dayOf(2), self); code != 1 || r.tip() != tip {
				t.Error("an old edition replaced a newer one:", code, out)
			}
		}
		expect(r, "30 30 30")
	})
	t.Run("a refused list and the next one", func(t *testing.T) {
		r := start(t)
		bad := big(dayOf(1), 100)
		bad.Rows[0].Code, bad.Rejected = "R", 1
		dir := filepath.Join(t.TempDir(), "edition")
		if err := bad.save(dir); err != nil {
			t.Fatal(err)
		}
		tip := r.tip()
		if code, _ := r.publish(&risk, dir, dayOf(1), self); code != 1 || r.tip() != tip {
			t.Error("a refused edition was published")
		}
		if code, out := r.publish(&npm, editions[&npm][1], dayOf(1), self); code != 0 {
			t.Error(out)
		}
		expect(r, "28 29 28")
	})
	t.Run("another list is published in between", func(t *testing.T) {
		r := start(t)
		if code, out := r.publish(&npm, editions[&npm][1], dayOf(1), between(r, &pypi, editions[&pypi][1], dayOf(1))); code != 0 || !strings.Contains(out, "the push was refused") {
			t.Error(code, out)
		}
		expect(r, "28 29 29")
	})
	t.Run("the same list is published in between", func(t *testing.T) {
		r := start(t)
		// The other one is of the next day, so this one is now too old.
		if code, out := r.publish(&npm, editions[&npm][1], dayOf(1), between(r, &npm, editions[&npm][2], dayOf(2))); code != 1 || !strings.Contains(out, "refused (day 1)") {
			t.Error(code, out)
		}
		expect(r, "28 30 28")
	})
	// The famous ones stay, and all others are gone since yesterday.
	next := func(day int, last string) string {
		dir, err := publish(t, &npm, offer(t, &npm, dayOf(day), nil), last)
		if err != nil && exitCode(err) != 6 {
			t.Fatal(err)
		}
		return dir
	}
	loss := next(1, many)
	// fuller holds the edition before that one.
	fuller := func(t *testing.T) remote {
		r := start(t)
		for _, file := range []string{npm.listFile(), npm.evidenceFile()} {
			b, err := os.ReadFile(filepath.Join(many, file))
			if err := errors.Join(err, os.WriteFile(filepath.Join(r.here, file), b, 0o600)); err != nil {
				t.Fatal(err)
			}
		}
		r.git("commit", "--quiet", "--all", "--amend", "-m", "first")
		r.git("push", "--quiet", "--force", "origin", "lists")
		return r
	}
	const done = "malware-npm was published"
	const look = done + ", but please look at it, because 0 packages say less than in the last edition and the sources no longer show 30 entries (datadog:gone-0, "
	// A push can succeed although its answer is lost. A stand-in for git does that
	// to the first push, or refuses it, and lets others publish in the meantime.
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	script, _ := filepath.Abs("publish.sh")
	other := func(k *kind, edition string, day time.Time) string {
		return fmt.Sprintf("(unset GIT_INDEX_FILE; %s=%s '%s' '%s' %s '%s' >&2) || [ $? = 6 ] || exit 99\n", asProgram, day.Add(5*time.Hour).Format(time.RFC3339), script, self, k.name, edition)
	}
	push := fmt.Sprintf("'%s' \"$@\" || exit 98\n", git)
	for what, c := range map[string]struct {
		start        func(*testing.T) remote
		edition      string
		first, after string // what the first push does, and the others
		code         int
		end, days    string
	}{
		"published, but a person must look":      {fuller, loss, push + "exit 0", "", 6, look, "28 29 28"},
		"the answer is lost":                     {start, editions[&npm][1], push + "exit 1", "", 0, done, "28 29 28"},
		"the answer is lost, look":               {fuller, loss, push + "exit 1", "", 6, look, "28 29 28"},
		"the answer is lost, look, another list": {fuller, loss, push + other(&pypi, editions[&pypi][1], dayOf(1)) + "exit 1", "", 6, look, "28 29 29"},
		"the answer is lost, a newer edition":    {fuller, loss, push + other(&npm, next(2, loss), dayOf(2)) + "exit 1", "", 1, "", "28 30 28"},
		"refused, a newer edition":               {fuller, loss, other(&npm, next(2, many), dayOf(2)) + "exit 1", "", 1, "", "28 30 28"},
		"refused once":                           {fuller, loss, "exit 1", "", 6, look, "28 29 28"},
		"refused for good":                       {fuller, loss, "exit 1", "exit 1", 1, "the push was refused", "28 28 28"},
		"nobody answers afterwards":              {start, editions[&npm][1], push + "mv BARE BARE-away; exit 1", "", 1, "nobody knows whether malware-npm was published", ""},
	} {
		t.Run(what, func(t *testing.T) {
			r, dir := c.start(t), t.TempDir()
			text := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = push ]; then\nif [ ! -e '%s/once' ]; then\n: > '%[1]s/once'\n%s\nfi\n%s\nfi\nexec '%s' \"$@\"\n",
				dir, strings.ReplaceAll(c.first, "BARE", "'"+r.bare+"'"), c.after, git)
			if err := os.WriteFile(filepath.Join(dir, "git"), []byte(text), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			code, out := r.publish(&npm, c.edition, dayOf(1), self)
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if code != c.code || !strings.HasPrefix(lines[len(lines)-1], c.end) {
				t.Errorf("exit %d, want %d: %s", code, c.code, out)
			}
			if c.days != "" {
				expect(r, c.days)
			}
		})
	}
	t.Run("nobody answers", func(t *testing.T) {
		r := start(t)
		if err := os.Rename(r.bare, r.bare+"-away"); err != nil {
			t.Fatal(err)
		}
		if code, _ := r.publish(&npm, editions[&npm][1], dayOf(1), self); code == 0 {
			t.Error("published to nowhere")
		}
	})
}
