package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var iphlp = windows.NewLazySystemDLL("iphlpapi.dll")

func addAddress(index int, p netip.Prefix) (context uint32, e error) {
	ip := p.Addr().As4()
	mask := net.CIDRMask(p.Bits(), 32)
	var instance uint32
	code, _, _ := iphlp.NewProc("AddIPAddress").Call(uintptr(binary.LittleEndian.Uint32(ip[:])), uintptr(binary.LittleEndian.Uint32(mask)), uintptr(index), uintptr(unsafe.Pointer(&context)), uintptr(unsafe.Pointer(&instance)))
	if code != 0 {
		return 0, windows.Errno(code)
	}
	return context, nil
}
func removeAddress(context uint32) error {
	if code, _, _ := iphlp.NewProc("DeleteIPAddress").Call(uintptr(context)); code != 0 {
		return windows.Errno(code)
	}
	return nil
}

// Выполняется отдельным процессом с правами администратора: добавляет адреса и убирает их,
// когда закрывается основное окно. Адреса не сохраняются в настройках Windows, DHCP не меняется.
func holdAddresses(parent, spec string) {
	pid, e := strconv.ParseUint(parent, 10, 32)
	parts := strings.Split(spec, ",")
	index, list, e2 := parseAccess(parts[0], parts[1:])
	if e != nil || e2 != nil {
		return
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if e != nil {
		return
	}
	defer windows.CloseHandle(h)
	for _, p := range list {
		if context, e := addAddress(index, p); e == nil {
			defer removeAddress(context)
		}
	}
	windows.WaitForSingleObject(h, windows.INFINITE)
}

// Адрес готов, когда Windows закончила проверку на дубликат и разрешает его использовать.
func ready(ip netip.Addr) bool {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if e != nil {
		return false
	}
	c.Close()
	return true
}
func openAccess(index string, raw []string) (any, error) {
	_, list, e := parseAccess(index, raw)
	if e != nil {
		return nil, e
	}
	spec := index
	for _, p := range list {
		spec += "," + p.String()
	}
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, e := windows.UTF16PtrFromString(exe)
	if e != nil {
		return nil, e
	}
	args, _ := windows.UTF16PtrFromString(fmt.Sprintf("--net %d %s", os.Getpid(), spec))
	if e = windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE); e != nil {
		return nil, errors.New("Нужно разрешение администратора Windows. Адреса не добавлены.")
	}
	var ok, bad []string
	for until := time.Now().Add(12 * time.Second); ; time.Sleep(300 * time.Millisecond) {
		ok, bad = nil, nil
		for _, p := range list {
			if ready(p.Addr()) {
				ok = append(ok, p.String())
			} else {
				bad = append(bad, p.String())
			}
		}
		if len(bad) == 0 || time.Now().After(until) {
			break
		}
	}
	if len(ok) == 0 {
		return nil, errors.New("Windows не добавила адреса. Возможно, они уже заняты в сети. Укажите другие.")
	}
	return map[string][]string{"ok": ok, "bad": bad}, nil
}
