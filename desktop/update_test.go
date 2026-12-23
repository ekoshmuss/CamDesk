package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func TestUpdate(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	for s, yes := range map[string]bool{"v0.1.9": false, "v0.3.0": false, "v0.4.3": false, "v0.4.4": true, "v0.10.0": true, "v2.0.0-beta": false, "v0.3": false} {
		if newer(s) != yes {
			t.Fatal(s)
		}
	}
	author := 18554654
	payload := "file"
	httpClient = &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		text := payload
		if r.URL.Host == "api.github.com" {
			text = fmt.Sprintf(`{"tag_name":"v0.4.4","author":{"id":%d},"assets":[{"name":"CamDesk-Setup.exe","browser_download_url":"https://github.com/ekoshmuss/CamDesk/releases/download/v0.4.4/CamDesk-Setup.exe","size":4,"digest":"sha256:%x"}]}`, author, sha256.Sum256([]byte("file")))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
	})}
	u, e := checkRelease()
	if e != nil || u.Version != "0.4.4" {
		t.Fatal(e, u)
	}
	path, e := download(u)
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(filepath.Dir(path))
	payload = "FAIL"
	if _, e = download(u); e == nil {
		t.Fatal("digest")
	}
	author = 41898282
	if _, e = checkRelease(); e != nil {
		t.Fatal("actions author", e)
	}
	author = 1
	if _, e = checkRelease(); e == nil {
		t.Fatal("author")
	}
}

func TestCancellationAndTimeout(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	httpClient = &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	u := Update{URL: "https://github.com/file", Size: 8}
	_, e := fetchInstaller(ctx, u, func(string) {})
	if !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, e = releaseContext(ctx)
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
}
