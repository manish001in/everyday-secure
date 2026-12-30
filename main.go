// Command risklist makes small public lists: CISA's judgements of security holes,
// and the npm and PyPI packages known to be malware. README.md explains them.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const usage = `risklist fetch -last DIR -to DIR        download the newest release, if it is new
risklist build -last DIR -out DIR FILE  make an edition and compare it with the last one
risklist check -last DIR DIR            the same again, and whether it is still current
risklist age FILE|ADDRESS               say whether a published list is current

All take -list NAME: risk (without it), malware-npm, malware-pypi,
docker-fingerprints or docker-vulns.
Give -first instead of -last DIR for the very first edition only.
Exit codes: 0 good, 1 refused or failed, 2 wrong use, 3 source not available,
4 source or list old, 5 nothing new, 6 good, but a person must look at it.
`

var errUsage = errors.New("wrong use")

func main() {
	err := run(os.Args[1:], nil, time.Now(), os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(exitCode(err))
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	for i, kind := range []error{errRefused, errUsage, errAway, errOld, errNothing, errLook} {
		if errors.Is(err, kind) {
			return i + 1
		}
	}
	return 1
}

func run(args []string, from *source, now time.Time, out io.Writer) error {
	wrong := fmt.Errorf("%w\n\n%s", errUsage, usage)
	if len(args) == 0 {
		return wrong
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	lastDir := flags.String("last", "", "")
	first := flags.Bool("first", false, "")
	to := flags.String("to", "", "")
	outDir := flags.String("out", "", "")
	list := flags.String("list", risk.name, "")
	if flags.Parse(args[1:]) != nil || kinds[*list] == nil {
		return wrong
	}
	k := kinds[*list]
	if from == nil {
		from = &k.source
	}
	ctx := context.Background()
	if command == "age" && flags.NArg() == 1 {
		e, err := age(ctx, k, flags.Arg(0), now)
		if err == nil {
			fmt.Fprintf(out, "current: %s with %d lines, source %s\n", k.name, len(e.entries()), e.Source.Format(time.DateOnly))
		}
		return err
	}
	// A missing last edition must be said, never skipped in silence.
	if *first == (*lastDir != "") {
		return wrong
	}
	var last *Edition
	if !*first {
		var err error
		if last, err = load(k, *lastDir); err != nil {
			return fmt.Errorf("the last edition cannot be used: %w", err)
		}
	}
	switch {
	case command == "fetch" && *to != "" && flags.NArg() == 0:
		var path string
		var err error
		switch {
		case k.malware():
			path, err = from.fetchMalware(ctx, k, last, *to, now)
		case k.docker():
			path, err = k.fetchDocker(ctx, last, *to, now, os.Stderr)
		default:
			path, err = from.fetch(ctx, last, *to, now)
		}
		if err == nil {
			fmt.Fprintln(out, path)
		}
		return err
	case command == "build" && *outDir != "" && flags.NArg() == 1:
		e, err := readRelease(k, flags.Arg(0))
		if err != nil {
			return err
		}
		if last != nil {
			e.remember(last)
		}
		if _, err := report(last, e, out); err != nil {
			return err
		}
		return e.save(*outDir)
	case command == "check" && flags.NArg() == 1:
		e, err := load(k, flags.Arg(0))
		if err != nil {
			return err
		}
		if e.Rules != rules {
			return refuse("rules", "another version of the program made it, build it again")
		}
		look, err := report(last, e, out)
		if err = errors.Join(err, current(e.Source, now)); err == nil && look != "" {
			err = fmt.Errorf("%w, because %s", errLook, look)
		}
		return err
	}
	return wrong
}

// report compares an edition with the last one and prints what is in it.
func report(last, e *Edition, out io.Writer) (look string, err error) {
	v := &verdict{}
	err = compare(last, e, v)
	t := e.tally()
	fmt.Fprintf(out, "%s, source %s %s\n", e.kind.name, e.Source.Format(time.DateOnly), e.Digest)
	switch {
	case e.kind.malware():
		e.reportMalware(t, out)
	case e.kind.docker():
		e.reportDocker(out)
	default:
		fmt.Fprintf(out, "published records %d, judged %d: yes %d, no %d, incomplete %d; no judgement %d; rejected records %d\n",
			t.published, t.judged, t.yes, t.no, t.judged-t.known(), t.published-t.judged, e.Rejected)
	}
	fmt.Fprintf(out, "list %d bytes packed\n", len(e.packed))
	for _, n := range v.notes {
		fmt.Fprintln(out, n)
	}
	for _, w := range v.warns {
		fmt.Fprintln(out, "warning:", w)
	}
	return v.look, err
}
