package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	web "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

//go:embed ui.html
var ui string

//go:embed art.png
var art []byte

func msg(s string) {
	title, _ := windows.UTF16PtrFromString("CamDesk")
	body, _ := windows.UTF16PtrFromString(s)
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), 16)
}
func installFile(exe, dest string) error {
	if e := os.MkdirAll(filepath.Dir(dest), 0755); e != nil {
		return e
	}
	data, e := os.ReadFile(exe)
	if e != nil {
		return e
	}
	if existing, e := os.ReadFile(dest); e == nil && !strings.Contains(string(existing), "CamDeskPreviewInstallMarker762") {
		return fmt.Errorf("Файл CamDesk.exe уже занят другой программой.")
	}
	tmp, e := os.CreateTemp(filepath.Dir(dest), "setup-*.tmp")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	ce := tmp.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(tmp.Name(), dest); e != nil {
		return fmt.Errorf("Закройте CamDesk и повторите установку. %v", e)
	}
	return nil
}
func install(exe, dest string, desktop, menu, auto bool) error {
	if e := installFile(exe, dest); e != nil {
		return e
	}
	script := `$ErrorActionPreference='Stop'
 $shell=New-Object -ComObject WScript.Shell
 function Shortcut($folder,$enabled){
 $file=Join-Path ([Environment]::GetFolderPath($folder)) 'CamDesk Preview.lnk'
 $s=$shell.CreateShortcut($file)
 if($enabled){$s.TargetPath=$env:CAMDESK_PATH; $s.WorkingDirectory=Split-Path $env:CAMDESK_PATH; $s.Save()}
 elseif($s.TargetPath -eq $env:CAMDESK_PATH){Remove-Item -LiteralPath $file}
 }
 ` + fmt.Sprintf("Shortcut 'DesktopDirectory' $%t\nShortcut 'Programs' $%t\nShortcut 'Startup' $%t", desktop, menu, auto)
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "CAMDESK_PATH="+dest)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("Файл установлен, но не удалось создать ярлыки. Запуск вручную из %s", dest)
	}
	return nil
}

// Обновление без мастера: ярлыки остаются прежними, прежняя версия закрывается за это время сама.
func replaceApp(exe, dest string, limit time.Duration) (e error) {
	for until := time.Now().Add(limit); ; time.Sleep(500 * time.Millisecond) {
		if e = installFile(exe, dest); e == nil || time.Now().After(until) {
			return e
		}
	}
}
func main() {
	runtime.LockOSThread()
	if len(os.Args) == 2 && os.Args[1] == "--local-discovery" {
		r, err := collect(nil, false)
		if err != nil || json.NewEncoder(os.Stdout).Encode(r) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "--net" {
		holdAddresses(os.Args[2], os.Args[3])
		return
	}
	root, e := os.UserCacheDir()
	if e != nil {
		msg(e.Error())
		return
	}
	exe, e := os.Executable()
	if e != nil {
		msg(e.Error())
		return
	}
	dest := filepath.Join(root, "Programs", "CamDesk Preview", "CamDesk.exe")
	setup := !strings.EqualFold(exe, dest)
	if setup && len(os.Args) == 2 && os.Args[1] == "--update" {
		if e := replaceApp(exe, dest, 30*time.Second); e != nil {
			msg("Обновление не установлено. Прежняя версия сохранена.\n" + e.Error())
		}
		if e := exec.Command(dest).Start(); e != nil {
			msg(e.Error())
		}
		return
	}
	title := "CamDesk  " + version + "   •   ONVIF"
	width, height := 1240, 790
	profile := "WebView"
	if setup {
		profile = "InstallerWebView"
		title = "Установка " + title
		width = 1110
		height = 710
	}
	if !single(profile, title) {
		return
	}
	w := web.NewWithOptions(web.WebViewOptions{AutoFocus: true, DataPath: filepath.Join(root, "CamDeskPreview", profile), WindowOptions: web.WindowOptions{Title: title, Width: uint(width), Height: uint(height), Center: true}})
	if w == nil {
		msg("Установите Microsoft Edge WebView2 Runtime и повторите запуск.")
		return
	}
	defer w.Destroy()
	w.Bind("closeApp", func() { w.Dispatch(w.Terminate) })
	if setup {
		w.Bind("picture", func() string { return base64.StdEncoding.EncodeToString(art) })
		w.Bind("installApp", func(a, b, c bool) string {
			if e := install(exe, dest, a, b, c); e != nil {
				return e.Error()
			}
			return ""
		})
		w.Bind("startApp", func() string {
			if e := exec.Command(dest).Start(); e != nil {
				return e.Error()
			}
			return ""
		})
	} else {
		w.Bind("networks", networks)
		w.Bind("normalize", addresses)
		w.Bind("cameraTask", func(q Request) {
			go func() {
				var data any
				var err error
				if q.Op == "pythonDiscovery" {
					data, err = pythonSearch()
				} else if q.Op == "discover" {
					data, err = search(q.Ranges)
				} else if q.Op == "access" {
					data, err = openAccess(q.Token, q.Ranges)
				} else {
					data, err = q.run()
				}
				message := ""
				if err != nil {
					message = err.Error()
				}
				output, _ := json.Marshal([]any{data, message})
				w.Dispatch(func() { w.Eval("completeTask(..." + string(output) + ")") })
			}()
		})
		var mu sync.Mutex
		var stop context.CancelFunc
		w.Bind("cancelDownload", func() {
			mu.Lock()
			defer mu.Unlock()
			if stop != nil {
				stop()
			}
		})
		w.Bind("updateApp", func(want string) {
			mu.Lock()
			defer mu.Unlock()
			if stop != nil {
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			stop = cancel
			go func() {
				defer cancel()
				report := func(text string) { w.Dispatch(func() { w.Eval(fmt.Sprintf("updateProgress(%q)", text)) }) }
				u, e := releaseContext(ctx)
				if e == nil && want != "" {
					if want != u.Version || u.URL == "" {
						e = fmt.Errorf("Обновите сведения о релизе.")
					} else {
						var path string
						path, e = fetchInstaller(ctx, u, report)
						if e == nil {
							mu.Lock()
							if ctx.Err() != nil {
								e = ctx.Err()
							} else {
								stop = nil
							}
							mu.Unlock()
							if e != nil {
								os.Remove(path)
							} else {
								report("SHA-256 совпадает. Установка и перезапуск CamDesk…")
								cmd := exec.Command(path, "--update")
								if e = cmd.Start(); e == nil {
									w.Dispatch(w.Terminate)
									return
								}
								e = fmt.Errorf("Windows не запустила установщик. Файл: %s. %w", path, e)
							}
						}
					}
				}
				info := ""
				switch {
				case errors.Is(e, context.DeadlineExceeded):
					info = "Сервер не ответил вовремя. Проверьте доступ к GitHub и повторите попытку."
				case ctx.Err() != nil:
					info = "Загрузка отменена."
				case e != nil:
					info = e.Error()
				}
				w.Dispatch(func() {
					mu.Lock()
					stop = nil
					mu.Unlock()
					w.Eval(fmt.Sprintf("answer(%q,%q)", u.Version, info))
				})
			}()
		})
	}
	page := strings.ReplaceAll(ui, "__SETUP__", fmt.Sprint(setup))
	page = strings.ReplaceAll(page, "__VERSION__", version)
	w.SetHtml(page)
	w.Run()
}

func init() {
	selectInterface = func(c *net.UDPConn, ip net.IP) error {
		raw, e := c.SyscallConn()
		if e != nil {
			return e
		}
		var se error
		e = raw.Control(func(fd uintptr) {
			se = syscall.SetsockoptInet4Addr(syscall.Handle(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, [4]byte(ip.To4()))
		})
		if e != nil {
			return e
		}
		return se
	}
}
