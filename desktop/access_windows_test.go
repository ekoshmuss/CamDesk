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

// Тестовый файл сам становится служебным процессом, как и CamDesk.exe.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "--net" {
		holdAddresses(os.Args[2])
		return
	}
	os.Exit(m.Run())
}

// Камера в другой подсети за настоящим коммутатором Hyper-V. Адрес камеры передаётся в CAMDESK_LAN.
func TestForeignSubnet(t *testing.T) {
	camera := os.Getenv("CAMDESK_LAN")
	if camera == "" {
		t.Skip("нужен имитатор камеры, см. test.yml")
	}
	const hikvision = "10.88.1.64" // этот адрес имитатор сообщает только multicast-ответом SADP
	sadp := false
	find := func() (Camera, bool) {
		var match Camera
		r, e := search()
		if e != nil {
			t.Fatal(e)
		}
		for _, line := range append(r.Diagnostics, r.Warnings...) {
			t.Log(line)
		}
		for _, dev := range r.Devices {
			t.Logf("%+v", dev)
			if dev.host() == camera {
				match = dev
			}
			if dev.host() == hikvision {
				sadp = dev.Brand == "Hikvision"
			}
		}
		return match, match.URL != ""
	}
	if _, ok := find(); ok {
		t.Fatal("камера видна без служебного процесса, проверка ничего не доказывает")
	}
	reveal = revealSubnets
	defer func() { reveal = nil }()
	for i := 0; i < 2; i++ { // повторный поиск должен дать тот же результат
		dev, ok := find()
		if !ok || dev.Brand != "Uniview" || dev.Foreign || !dev.Other || dev.Source != "ONVIF" || dev.MAC == "" {
			t.Fatal(ok, dev)
		}
		if !sadp {
			t.Fatal("ответ SADP не прошёл брандмауэр")
		}
	}
}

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
	if r, e := search(); e != nil || r.Sent == 0 {
		t.Fatal(r, e)
	}
}
