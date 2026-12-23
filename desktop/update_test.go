package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func TestUpdate(t *testing.T) {
	old := httpClient
	defer func() { httpClient = old }()
	for s, yes := range map[string]bool{"v0.1.9": false, "v0.3.0": false, "v0.3.1": false, "v0.3.2": true, "v0.10.0": true, "v2.0.0-beta": false, "v0.3": false} {
		if newer(s) != yes {
			t.Fatal(s)
		}
	}
	author := 18554654
	payload := "file"
	httpClient = &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		text := payload
		if r.URL.Host == "api.github.com" {
			text = fmt.Sprintf(`{"tag_name":"v0.3.2","author":{"id":%d},"assets":[{"name":"CamDesk-Setup.exe","browser_download_url":"https://github.com/ekoshmuss/CamDesk/releases/download/v0.3.2/CamDesk-Setup.exe","size":4,"digest":"sha256:%x"}]}`, author, sha256.Sum256([]byte("file")))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
	})}
	u, e := checkRelease()
	if e != nil || u.Version != "0.3.2" {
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
	author = 1
	if _, e = checkRelease(); e == nil {
		t.Fatal("author")
	}
}
