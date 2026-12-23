package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var iphlp = windows.NewLazySystemDLL("iphlpapi.dll")
var winsock = windows.NewLazySystemDLL("ws2_32.dll")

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

// Адрес готов, когда Windows закончила проверку на дубликат и разрешает его использовать.
func ready(ip netip.Addr) bool {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
	if e != nil {
		return false
	}
	c.Close()
	return true
}

// Ответы Hikvision и Dahua приходят на multicast-группу. Брандмауэр Windows их отбрасывает,
// пока для программы нет разрешения. Правило действует только для файла CamDesk.
func allowFirewall(exe string) {
	netsh := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	run := func(args ...string) {
		cmd := exec.Command(netsh, append([]string{"advfirewall", "firewall"}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		cmd.Run()
	}
	run("delete", "rule", "name=all", "dir=in", "program="+exe)
	run("add", "rule", "name=CamDesk", "dir=in", "action=allow", "program="+exe, "profile=any", "enable=yes")
}

// Слушает сегмент и спрашивает, кто в нём есть. Возвращает адреса замеченных устройств.
func listen(n Network, limit time.Duration, seen func(netip.Addr)) error {
	s, e := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, 0)
	if e != nil {
		return e
	}
	defer syscall.Closesocket(s)
	self := netip.MustParseAddr(n.IP)
	if e = syscall.Bind(s, &syscall.SockaddrInet4{Addr: self.As4()}); e != nil {
		return e
	}
	mode, got := uint32(1), uint32(0)
	const receiveAll = 0x98000001 // SIO_RCVALL
	if e = syscall.WSAIoctl(s, receiveAll, (*byte)(unsafe.Pointer(&mode)), 4, nil, 0, &got, nil, 0); e != nil {
		return e
	}
	syscall.SetsockoptInt(s, syscall.SOL_SOCKET, 0x1006, 250) // SO_RCVTIMEO
	syscall.SetsockoptInt(s, syscall.IPPROTO_IP, 2, 1)        // IP_HDRINCL
	syscall.SetsockoptInet4Addr(s, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, self.As4())
	all := syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: [4]byte{224, 0, 0, 1}}
	sendto := winsock.NewProc("sendto")
	ask := func() {
		// Нулевой отправитель нужен камерам без шлюза со строгой проверкой обратного маршрута.
		for _, from := range []netip.Addr{self, netip.IPv4Unspecified()} {
			q := igmpQuery(from)
			// syscall.Sendto в Go для Windows не реализован.
			if n, _, e := sendto.Call(uintptr(s), uintptr(unsafe.Pointer(&q[0])), uintptr(len(q)), 0, uintptr(unsafe.Pointer(&all)), unsafe.Sizeof(all)); int32(n) < 0 && debug != nil {
				debug(from, e)
			}
		}
	}
	buf := make([]byte, 65535)
	recv := winsock.NewProc("recv")
	start, asked := time.Now(), 0
	for time.Since(start) < limit {
		if asked < 3 && time.Since(start) >= time.Duration(asked)*1200*time.Millisecond {
			ask()
			asked++
		}
		size, _, _ := recv.Call(uintptr(s), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
		if n := int32(size); n > 0 {
			if ip, ok := neighbor(buf[:n]); ok {
				seen(ip)
			}
		}
	}
	return nil
}

var debug func(...any)

type found struct {
	index int
	seen  map[netip.Addr]bool
}

func observe(nets []Network, limit time.Duration) []found {
	var wg sync.WaitGroup
	var mu sync.Mutex
	list := map[int]*found{}
	for _, n := range nets {
		if list[n.Index] != nil {
			continue // один сокет на адаптер
		}
		f := &found{n.Index, map[netip.Addr]bool{}}
		list[n.Index] = f
		wg.Add(1)
		go func() {
			defer wg.Done()
			listen(n, limit, func(ip netip.Addr) { mu.Lock(); f.seen[ip] = true; mu.Unlock() })
		}()
	}
	wg.Wait()
	out := []found{}
	for _, f := range list {
		out = append(out, *f)
	}
	return out
}

// Пробует адреса по порядку: занятый в сети Windows использовать не разрешит.
func join(index int, options []netip.Prefix) (uint32, bool) {
	for _, p := range options {
		context, e := addAddress(index, p)
		if e != nil {
			continue
		}
		for i := 0; i < 25; i++ {
			if ready(p.Addr()) {
				return context, true
			}
			time.Sleep(200 * time.Millisecond)
		}
		removeAddress(context)
	}
	return 0, false
}

func eventNames(pid int) (scan, done *uint16) {
	scan, _ = windows.UTF16PtrFromString(fmt.Sprintf(`Local\CamDeskPreview.Scan.%d`, pid))
	done, _ = windows.UTF16PtrFromString(fmt.Sprintf(`Local\CamDeskPreview.Done.%d`, pid))
	return
}

// Отдельный процесс с правами администратора. Он ничего не принимает от основного окна, кроме
// сигнала «искать», сам узнаёт подсети сегмента и даёт компьютеру временный адрес в каждой.
// Адреса не сохраняются в настройках Windows и снимаются при закрытии CamDesk.
func holdAddresses(parent string) {
	pid, e := strconv.ParseUint(parent, 10, 31)
	if e != nil {
		return
	}
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if e != nil {
		return
	}
	scanName, doneName := eventNames(int(pid))
	scan, e := windows.OpenEvent(windows.SYNCHRONIZE, false, scanName)
	if e != nil {
		return
	}
	done, e := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, doneName)
	if e != nil {
		return
	}
	if exe, e := os.Executable(); e == nil {
		allowFirewall(exe)
	}
	windows.SetEvent(done) // готов к работе
	var mu sync.Mutex
	var added []uint32
	defer func() {
		for _, context := range added {
			removeAddress(context)
		}
	}()
	for {
		which, e := windows.WaitForMultipleObjects([]windows.Handle{h, scan}, false, windows.INFINITE)
		if e != nil || which != windows.WAIT_OBJECT_0+1 {
			return
		}
		nets := networks()
		var wg sync.WaitGroup
		for _, f := range observe(nets, 4500*time.Millisecond) {
			for _, options := range plan(f.seen, nets) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if context, ok := join(f.index, options); ok {
						mu.Lock()
						added = append(added, context)
						mu.Unlock()
					}
				}()
			}
		}
		wg.Wait()
		windows.SetEvent(done)
	}
}

var helper struct {
	scan, done windows.Handle
	running    bool
}

func startHelper() error {
	if helper.scan == 0 {
		// Доступ только владельцу, администраторам и системе.
		user, e := windows.GetCurrentProcessToken().GetTokenUser()
		if e != nil {
			return e
		}
		sd, e := windows.SecurityDescriptorFromString("D:P(A;;GA;;;BA)(A;;GA;;;SY)(A;;GA;;;" + user.User.Sid.String() + ")")
		if e != nil {
			return e
		}
		sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(*sa))
		scanName, doneName := eventNames(os.Getpid())
		scan, e := windows.CreateEvent(sa, 0, 0, scanName)
		if e != nil {
			return e
		}
		done, e := windows.CreateEvent(sa, 0, 0, doneName)
		if e != nil {
			windows.CloseHandle(scan)
			return e
		}
		helper.scan, helper.done = scan, done
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, e := windows.UTF16PtrFromString(exe)
	if e != nil {
		return e
	}
	args, _ := windows.UTF16PtrFromString(fmt.Sprintf("--net %d", os.Getpid()))
	if e = windows.ShellExecute(0, verb, file, args, nil, windows.SW_HIDE); e != nil {
		return errors.New("Камеры из других подсетей не проверены: Windows не получила разрешение администратора. Повторите поиск и нажмите «Да».")
	}
	if r, _ := windows.WaitForSingleObject(helper.done, 20000); r != windows.WAIT_OBJECT_0 {
		return errors.New("Камеры из других подсетей не проверены: служебный процесс CamDesk не ответил.")
	}
	helper.running = true
	return nil
}

// Запускает поиск чужих подсетей параллельно с обычным. Возвращает функцию ожидания.
func revealSubnets() (func() error, error) {
	if !helper.running {
		if e := startHelper(); e != nil {
			return nil, e
		}
	}
	windows.ResetEvent(helper.done)
	windows.SetEvent(helper.scan)
	return func() error {
		if r, _ := windows.WaitForSingleObject(helper.done, 40000); r != windows.WAIT_OBJECT_0 {
			helper.running = false
			return errors.New("Поиск других подсетей прерван. Повторите поиск.")
		}
		return nil
	}, nil
}

func init() {
	// Таблица соседей Windows: IP и MAC устройств, с которыми компьютер обменялся ARP.
	neighbors = func() map[string]string {
		out := map[string]string{}
		var size uint32
		proc := iphlp.NewProc("GetIpNetTable")
		proc.Call(0, uintptr(unsafe.Pointer(&size)), 0)
		if size < 4 {
			return out
		}
		size += 4096
		b := make([]byte, size)
		if code, _, _ := proc.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0); code != 0 {
			return out
		}
		for i, count := 0, int(binary.LittleEndian.Uint32(b)); i < count && 4+24*(i+1) <= len(b); i++ {
			row := b[4+24*i:] // индекс, длина MAC, MAC[8], IPv4, тип
			if kind := binary.LittleEndian.Uint32(row[20:]); binary.LittleEndian.Uint32(row[4:]) != 6 || kind != 3 && kind != 4 {
				continue
			}
			if mac := cleanMAC(net.HardwareAddr(row[8:14]).String()); mac != "" {
				out[netip.AddrFrom4([4]byte(row[16:20])).String()] = mac
			}
		}
		return out
	}
}
