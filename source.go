package main

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const maxRelease = 3 << 30

var errAway = errors.New("the source is not available")

// source is where files come from: the list of releases and their place, or for
// malware OSV's file and Datadog's. Tests put their own server here.
type source struct{ api, files string }

type release struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
	State  string `json:"state"`
	Size   int64  `json:"size"`
	day    time.Time
}

// newest finds the latest full daily release. The same file hangs on every
// hourly release of its day.
func (s source) newest(ctx context.Context) (release, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	resp, err := get(ctx, s.api, os.Getenv("GITHUB_TOKEN"))
	if err != nil {
		return release{}, err
	}
	defer resp.Body.Close()
	var releases []struct{ Assets []release }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&releases); err != nil {
		return release{}, fmt.Errorf("%w: its answer cannot be read: %v", errAway, err)
	}
	var offers []release // of the newest day
	for _, r := range releases {
		for _, a := range r.Assets {
			m := risk.archive.FindStringSubmatch(a.Name)
			if m == nil || a.State != "uploaded" {
				continue
			}
			if a.day, err = time.Parse(time.DateOnly, m[1]); err != nil {
				continue
			}
			if offers != nil && a.day.After(offers[0].day) {
				offers = nil
			}
			if offers == nil || a.day.Equal(offers[0].day) {
				offers = append(offers, a)
			}
		}
	}
	if offers == nil {
		return release{}, fmt.Errorf("%w: it offers no full daily release", errAway)
	}
	for _, o := range offers {
		if o.Digest != offers[0].Digest {
			return o, refuse("offer", "there are two different files called %s", o.Name)
		}
		if !digestForm.MatchString(o.Digest) || !strings.HasPrefix(o.URL, s.files) || o.Size > maxRelease {
			return o, refuse("offer", "%s has no digest, a strange address or a strange size", o.Name)
		}
	}
	return offers[0], nil
}

// fetch puts the newest release into dir, unless last was made from it.
func (s source) fetch(ctx context.Context, last *Edition, dir string, now time.Time) (string, error) {
	r, err := s.newest(ctx)
	if err != nil {
		return "", err
	}
	if err := errors.Join(current(r.day, now), follows(last, r.day, r.Digest)); err != nil {
		return "", err
	}
	path := filepath.Join(dir, r.Name)
	hash := sha256.New()
	return path, download(ctx, r.URL, path, r.Size, hash, func(_ http.Header, size int64) bool {
		return size == r.Size && fmt.Sprintf("sha256:%x", hash.Sum(nil)) == r.Digest
	})
}

// fetchMalware puts both files for one malware list into dir. They always have
// the same address, so the day is the one on which they were the newest.
func (s source) fetchMalware(ctx context.Context, k *kind, last *Edition, dir string, now time.Time) (string, error) {
	day := now.UTC().Truncate(24 * time.Hour)
	if err := follows(last, day, ""); err != nil {
		return "", err
	}
	path := filepath.Join(dir, day.Format(time.DateOnly)+"_"+k.ecosystem+".zip")
	if err := download(ctx, s.files, besides(path), maxManifest, md5.New(), nil); err != nil {
		return "", fmt.Errorf("Datadog's list: %w", err)
	}
	hash := md5.New() // Google gives no better one. It is against damage, not against forgery.
	err := download(ctx, s.api, path, maxRelease, hash, func(h http.Header, _ int64) bool {
		return slices.Contains(h.Values("X-Goog-Hash"), "md5="+base64.StdEncoding.EncodeToString(hash.Sum(nil)))
	})
	if err != nil {
		_ = os.Remove(besides(path))
		return "", fmt.Errorf("OSV's file: %w", err)
	}
	return path, nil
}

// download gives a file its name only when all of it is there and good.
func download(ctx context.Context, url, path string, most int64, hash hash.Hash, good func(http.Header, int64) bool) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	resp, err := get(ctx, url, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.Create(path + ".part")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, most+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("%w: the download stopped: %v", errAway, err)
	}
	if n > most || good != nil && !good(resp.Header, n) {
		return fmt.Errorf("%w: the download does not match its size or checksum", errAway)
	}
	return os.Rename(f.Name(), path)
}

func get(ctx context.Context, url, token string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "risklist")
	// The published file is packed already. Another layer would change its bytes.
	req.Header.Set("Accept-Encoding", "identity")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errAway, err)
	}
	packing := resp.Header.Get("Content-Encoding")
	if resp.StatusCode != http.StatusOK || packing != "" && packing != "identity" {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: it answered %s, packed as %q", errAway, resp.Status, packing)
	}
	return resp, nil
}

// age says whether the published list, at an address or in a file, is current
// and sound.
func age(ctx context.Context, k *kind, place string, now time.Time) (*Edition, error) {
	var in io.ReadCloser
	var err error
	if strings.Contains(place, "://") {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		resp, failed := get(ctx, place, "")
		if failed != nil {
			return nil, failed
		}
		in = resp.Body
	} else {
		in, err = os.Open(place)
	}
	if err != nil {
		return nil, err
	}
	defer in.Close()
	packed, err := io.ReadAll(io.LimitReader(in, maxPacked+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errAway, err)
	}
	e, err := unpack(k, packed)
	if err != nil {
		return nil, err
	}
	v := &verdict{}
	e.sound(v)
	err = errors.Join(v.err(), current(e.Source, now))
	if k.docker() {
		for _, part := range k.parts() {
			if now.Sub(e.Parts[part]) > 72*time.Hour { // its day and two more
				err = errors.Join(err, fmt.Errorf("%w: %s was last good on %s", errOld, part, partDate(e.Parts[part])))
			}
		}
	}
	return e, err
}
