package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

//go:embed camdesk_discover.py
var discoveryScript string

func pythonSearch() (Result, error) {
	var r Result
	root, e := os.UserCacheDir()
	if e != nil {
		return r, e
	}
	// Не запускаем исполняемые файлы из каталога открытого документа.
	for _, path := range []string{filepath.Join(os.Getenv("SystemRoot"), "py.exe"), filepath.Join(root, "Programs", "Python", "Launcher", "py.exe")} {
		if !filepath.IsAbs(path) {
			continue
		}
		if _, e := os.Stat(path); e != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "-3", "-I", "-S", "-X", "utf8", "-c", discoveryScript, "--json")
		cmd.Dir = root
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		data, e := cmd.Output()
		if e != nil {
			if failure, ok := e.(*exec.ExitError); ok {
				return r, fmt.Errorf("Python: %s", strings.TrimSpace(string(failure.Stderr)))
			}
			return r, e
		}
		if e = json.Unmarshal(data, &r); e != nil {
			return r, fmt.Errorf("Python не вернул отчёт CamDesk.")
		}
		return r, nil
	}
	return r, fmt.Errorf("Не найден Python Launcher (py.exe). Используйте обычную кнопку «Поиск камер» или установите Python 3 с py.exe.")
}
