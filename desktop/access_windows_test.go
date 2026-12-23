package main

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestReplaceApp(t *testing.T) {
	dir := t.TempDir()
	exe, dest := filepath.Join(dir, "new.exe"), filepath.Join(dir, "app", "CamDesk.exe")
	os.WriteFile(exe, []byte("v2"), 0700)
	os.MkdirAll(filepath.Dir(dest), 0700)
	os.WriteFile(dest, []byte("v1 CamDeskPreviewInstallMarker762"), 0700)
	// Работающая программа держит свой файл открытым без права удаления.
	name, _ := windows.UTF16PtrFromString(dest)
	h, e := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	if replaceApp(exe, dest, 0) == nil {
		t.Fatal("locked file replaced")
	}
	time.AfterFunc(1200*time.Millisecond, func() { windows.CloseHandle(h) })
	if e = replaceApp(exe, dest, 10*time.Second); e != nil {
		t.Fatal(e)
	}
	if data, _ := os.ReadFile(dest); string(data) != "v2" {
		t.Fatal(string(data))
	}
}

// Проверяет настоящий сетевой стек Windows. Нужны права администратора.
func TestTemporaryAddress(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("нужны права администратора")
	}
	nets := networks()
	if len(nets) == 0 {
		t.Skip("нет сети")
	}
	p := netip.MustParsePrefix("192.168.231.249/24")
	context, e := addAddress(nets[0].Index, p)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; !ready(p.Addr()); i++ {
		if i > 50 {
			t.Fatal("address is not ready")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !local(netip.MustParseAddr("192.168.231.64"), networks()) {
		t.Fatal("subnet is not local")
	}
	if e = removeAddress(context); e != nil {
		t.Fatal(e)
	}
	if ready(p.Addr()) {
		t.Fatal("address is still present")
	}
	out, _ := exec.Command("ipconfig").Output()
	if strings.Contains(string(out), "192.168.231.249") {
		t.Fatal("address is still listed")
	}
	if r, e := search(nil); e != nil || r.Sent == 0 {
		t.Fatal(r, e)
	}
}
