package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const version = "0.3.0"
const repo = "ekoshmuss/CamDesk"
const asset = "CamDesk-Setup.exe"

var httpClient = &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
	if len(via) > 5 || r.URL.Scheme != "https" || !(r.URL.Host == "github.com" || r.URL.Host == "release-assets.githubusercontent.com" || r.URL.Host == "objects.githubusercontent.com") {
		return errors.New("Неизвестный источник файла")
	}
	return nil
}}

type Release struct {
	Tag    string `json:"tag_name"`
	Author struct{ ID int64 }
	Assets []struct {
		Name, Digest string
		Size         int64
		URL          string `json:"browser_download_url"`
	}
}
type Update struct {
	Version, URL, Digest string
	Size                 int64
}

func newer(tag string) bool {
	if !regexp.MustCompile(`^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`).MatchString(tag) {
		return false
	}
	for i, s := range strings.Split(tag[1:], ".") {
		n, _ := strconv.Atoi(s)
		o, _ := strconv.Atoi(strings.Split(version, ".")[i])
		if n != o {
			return n > o
		}
	}
	return false
}
func checkRelease() (Update, error) {
	r, e := httpClient.Get("https://api.github.com/repos/" + repo + "/releases/latest")
	if e != nil {
		return Update{}, e
	}
	defer r.Body.Close()
	if r.StatusCode == 404 {
		return Update{}, errors.New("Публичный релиз CamDesk пока недоступен.")
	}
	if r.StatusCode != 200 {
		return Update{}, fmt.Errorf("GitHub HTTP %d", r.StatusCode)
	}
	var rel Release
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rel) != nil || rel.Author.ID != 18554654 {
		return Update{}, errors.New("Не удалось подтвердить автора релиза.")
	}
	if !newer(rel.Tag) {
		return Update{Version: version}, nil
	}
	url := "https://github.com/" + repo + "/releases/download/" + rel.Tag + "/" + asset
	for _, a := range rel.Assets {
		if a.URL == url && a.Name == asset && a.Size > 0 && a.Size < 100<<20 && regexp.MustCompile("^sha256:[0-9a-f]{64}$").MatchString(a.Digest) {
			return Update{rel.Tag[1:], url, a.Digest, a.Size}, nil
		}
	}
	return Update{}, errors.New("В релизе нет установщика с контрольной суммой SHA-256.")
}
func download(u Update) (string, error) {
	r, e := httpClient.Get(u.URL)
	if e != nil {
		return "", e
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", errors.New("Не удалось скачать установщик.")
	}
	dir, e := os.MkdirTemp("", "CamDesk-")
	if e != nil {
		return "", e
	}
	path := filepath.Join(dir, asset)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		return "", e
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, u.Size+1))
	closeErr := f.Close()
	if e != nil || closeErr != nil || n != u.Size || fmt.Sprintf("sha256:%x", h.Sum(nil)) != u.Digest {
		os.Remove(path)
		return "", errors.New("Контрольная сумма не совпала. Обновление отменено.")
	}
	return path, nil
}
