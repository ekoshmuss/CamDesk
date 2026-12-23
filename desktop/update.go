package main

import (
	"context"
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

const version = "0.4.1"
const repo = "ekoshmuss/CamDesk"
const asset = "CamDesk-Setup.exe"

// Владелец ekoshmuss и github-actions[bot], от имени которого релиз публикует release.yml.
var trusted = map[int64]bool{18554654: true, 41898282: true}

var httpClient = &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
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
	return releaseContext(context.Background())
}
func releaseContext(parent context.Context) (Update, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if e != nil {
		return Update{}, e
	}
	r, e := httpClient.Do(req)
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
	if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&rel) != nil || !trusted[rel.Author.ID] {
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
	return fetchInstaller(context.Background(), u, func(string) {})
}

type counter struct {
	timer    *time.Timer
	n, total int64
	last     int64
	report   func(string)
}

func (c *counter) Write(b []byte) (int, error) {
	if c.timer != nil {
		c.timer.Reset(40 * time.Second)
	}
	c.n += int64(len(b))
	percent := 100 * c.n / c.total
	if percent != c.last {
		c.last = percent
		c.report(fmt.Sprintf("Скачано %d %% · %.1f из %.1f МБ", percent, float64(c.n)/1048576, float64(c.total)/1048576))
	}
	return len(b), nil
}
func fetchInstaller(parent context.Context, u Update, report func(string)) (string, error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	const idle = 40 * time.Second
	watchdog := time.AfterFunc(idle, func() { cancel(context.DeadlineExceeded) })
	defer watchdog.Stop()
	req, e := http.NewRequestWithContext(ctx, "GET", u.URL, nil)
	if e != nil {
		return "", e
	}
	report("Подключение к серверу загрузки GitHub…")
	r, e := httpClient.Do(req)
	if e != nil {
		if context.Cause(ctx) != nil {
			return "", context.Cause(ctx)
		}
		return "", fmt.Errorf("Не удалось подключиться к серверу загрузки: %w", e)
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return "", fmt.Errorf("Загрузка прервана. GitHub HTTP %d", r.StatusCode)
	}
	dir, e := os.MkdirTemp("", "CamDesk-")
	if e != nil {
		return "", e
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, asset)
	f, e := os.OpenFile(path+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		return "", e
	}
	n, e := io.Copy(io.MultiWriter(f, &counter{timer: watchdog, total: u.Size, last: -1, report: report}), io.LimitReader(r.Body, u.Size+1))
	watchdog.Stop()
	ce := f.Close()
	if context.Cause(ctx) != nil {
		return "", context.Cause(ctx)
	}
	if e != nil {
		return "", fmt.Errorf("Загрузка прервана: %w", e)
	}
	if ce != nil {
		return "", ce
	}
	if n != u.Size {
		return "", fmt.Errorf("Размер файла не совпал. Получено %d из %d байт.", n, u.Size)
	}
	if e = ctx.Err(); e != nil {
		return "", e
	}
	report("Проверка SHA-256 загруженного файла…")
	data, e := os.ReadFile(path + ".part")
	if e != nil {
		return "", e
	}
	if fmt.Sprintf("sha256:%x", sha256.Sum256(data)) != u.Digest {
		return "", errors.New("Контрольная сумма не совпала. Обновление отменено.")
	}
	if e = ctx.Err(); e != nil {
		return "", e
	}
	if e = os.Rename(path+".part", path); e != nil {
		return "", e
	}
	keep = true
	return path, nil
}
