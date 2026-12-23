package main

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	web "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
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
func install(exe, dest string, desktop, menu, auto bool) error {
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
	if e = cmd.Run(); e != nil {
		return fmt.Errorf("Файл установлен, но не удалось создать ярлыки. Запуск вручную из %s", dest)
	}
	return nil
}
func main() {
	runtime.LockOSThread()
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
	title := "CamDesk  " + version + "   •   Предпросмотр"
	width, height := 1240, 790
	if setup {
		title = "Установка " + title
		width = 1110
		height = 710
	}
	w := web.NewWithOptions(web.WebViewOptions{AutoFocus: true, DataPath: filepath.Join(root, "CamDeskPreview", "WebView"), WindowOptions: web.WindowOptions{Title: title, Width: uint(width), Height: uint(height), Center: true}})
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
		w.Bind("updateApp", func(want string) {
			go func() {
				u, e := checkRelease()
				if e == nil && want != "" {
					if want != u.Version || u.URL == "" {
						e = fmt.Errorf("Обновите сведения о релизе.")
					} else {
						var file string
						file, e = download(u)
						if e == nil {
							e = exec.Command(file).Start()
							if e == nil {
								w.Dispatch(w.Terminate)
								return
							}
						}
					}
				}
				info := ""
				if e != nil {
					info = e.Error()
				}
				w.Dispatch(func() { w.Eval(fmt.Sprintf("answer(%q,%q)", u.Version, info)) })
			}()
		})
	}
	page := strings.ReplaceAll(ui, "__SETUP__", fmt.Sprint(setup))
	page = strings.ReplaceAll(page, "__VERSION__", version)
	w.SetHtml(page)
	w.Run()
}
