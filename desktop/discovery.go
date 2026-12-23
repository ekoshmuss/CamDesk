package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Network struct {
	Name, IP, Subnet string
	Index            int
}
type Camera struct {
	URL, Name, Hardware, Source, MAC, Kind string
	Foreign, Inactive                      bool
}
type Result struct {
	Devices      []Camera
	Sent, Failed int
	Warnings     []string
}

const searchTime = 5 * time.Second

var networks = func() []Network {
	list := []Network{}
	ifaces, _ := net.Interfaces()
	for _, nic := range ifaces {
		if nic.Flags&net.FlagUp == 0 || nic.Flags&net.FlagLoopback != 0 || nic.Flags&net.FlagMulticast == 0 {
			continue
		}
		aa, _ := nic.Addrs()
		for _, addr := range aa {
			ip, ok := addr.(*net.IPNet)
			if !ok || ip.IP.To4() == nil {
				continue
			}
			list = append(list, Network{nic.Name, ip.IP.String(), ip.IP.Mask(ip.Mask).String() + "/" + strings.Split(ip.String(), "/")[1], nic.Index})
		}
	}
	return list
}

func parseReply(data []byte, id, source string) []Camera {
	var body Node
	if xml.Unmarshal(data, &body) != nil || body.val("Header", "RelatesTo") != id {
		return nil
	}
	var found []Camera
	for _, m := range body.get("Body", "ProbeMatches").all("ProbeMatch") {
		dev := Camera{Source: "ONVIF"}
		types := strings.ToLower(m.val("Types"))
		known := strings.Contains(types, "networkvideotransmitter")
		if strings.Contains(types, "networkvideostorage") || strings.Contains(types, "networkvideorecorder") {
			dev.Kind = "Регистратор"
			known = true
		}
		for _, raw := range strings.Fields(m.val("Scopes")) {
			u, e := url.Parse(raw)
			if e != nil || u.Scheme != "onvif" {
				continue
			}
			known = true
			key, val, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
			if !ok || len(val) > 160 {
				continue
			}
			switch key {
			case "type":
				if strings.EqualFold(val, "NetworkVideoStorage") || strings.EqualFold(val, "NetworkVideoRecorder") {
					dev.Kind = "Регистратор"
				}
			case "mac":
				dev.MAC = cleanMAC(val)
			case "name":
				dev.Name = val
			case "hardware":
				dev.Hardware = val
			}
		}
		if !known {
			continue
		}
		before := len(found)
		for _, raw := range strings.Fields(m.val("XAddrs")) {
			u, e := endpoint(raw)
			if e != nil || u.Hostname() != source {
				continue
			}
			dev.URL = u.String()
			found = append(found, dev)
		}
		if before == len(found) && dev.MAC != "" {
			found = append(found, dev)
		}
	}
	return found
}

func cleanMAC(raw string) string {
	hw, e := net.ParseMAC(strings.TrimSpace(raw))
	if e != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
		return ""
	}
	return hw.String()
}
func vendorCamera(ip string, port int, mac string) (Camera, bool) {
	mac = cleanMAC(mac)
	addr, e := netip.ParseAddr(ip)
	if ip == "" || ip == "0.0.0.0" || ip == "255.255.255.255" {
		return Camera{MAC: mac}, mac != ""
	}
	if e != nil || !addr.Is4() {
		return Camera{}, false
	}
	if port < 1 || port > 65535 {
		port = 80
	}
	u, e := endpoint("http://" + ip)
	if e != nil {
		return Camera{}, false
	}
	if port != 80 {
		u.Host += ":" + strconv.Itoa(port)
	}
	return Camera{URL: u.String(), MAC: mac}, true
}

// Hikvision SADP. Ответ приходит на multicast-группу, поэтому виден и из чужой подсети.
func parseSADP(data []byte) []Camera {
	var m Node
	if xml.Unmarshal(data, &m) != nil || m.XMLName.Local != "ProbeMatch" {
		return nil
	}
	port, _ := strconv.Atoi(m.val("HttpPort"))
	dev, ok := vendorCamera(m.val("IPv4Address"), port, m.val("MAC"))
	if !ok {
		return nil
	}
	dev.Source, dev.Name = "SADP", "Hikvision"
	dev.Hardware = m.val("DeviceDescription")

	dev.Inactive = strings.EqualFold(m.val("Activated"), "false")
	return []Camera{dev}
}

func dahuaPacket(body string) []byte {
	head := make([]byte, 32)
	copy(head, "\x20\x00\x00\x00DHIP")
	binary.LittleEndian.PutUint64(head[16:], uint64(len(body)))
	binary.LittleEndian.PutUint64(head[24:], uint64(len(body)))
	return append(head, body...)
}
func parseDahua(data []byte) []Camera {
	if len(data) < 32 || string(data[4:8]) != "DHIP" {
		return nil
	}
	var m struct {
		MAC, Method string
		Params      struct {
			DeviceInfo struct {
				IPv4Address                                      struct{ IPAddress string }
				DeviceType, Vendor, MacAddress, MAC, DeviceClass string
				HttpPort                                         int
			}
		}
	}
	if json.Unmarshal(bytes.TrimRight(data[32:], "\x00\r\n "), &m) != nil || m.Method != "client.notifyDevInfo" {
		return nil
	}
	d := m.Params.DeviceInfo
	mac := m.MAC
	if cleanMAC(mac) == "" {
		mac = d.MacAddress
	}
	if cleanMAC(mac) == "" {
		mac = d.MAC
	}
	dev, ok := vendorCamera(d.IPv4Address.IPAddress, d.HttpPort, mac)
	if !ok {
		return nil
	}
	dev.Source, dev.Name, dev.Hardware = "DHIP", d.Vendor, d.DeviceType
	if strings.EqualFold(d.DeviceClass, "NVR") || strings.EqualFold(d.DeviceClass, "DVR") {
		dev.Kind = "Регистратор"
	}
	if dev.Name == "" {
		dev.Name = "Dahua"
	}
	return []Camera{dev}
}

var selectInterface = func(c *net.UDPConn, ip net.IP) error { return nil }

func uuid() string {
	b := random(16)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func wsProbe(id, types string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:n="http://www.onvif.org/ver10/network/wsdl"><s:Header><a:MessageID>` + id + `</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header><s:Body><d:Probe>` + types + `</d:Probe></s:Body></s:Envelope>`)
}

const videoType = "<d:Types>n:NetworkVideoTransmitter</d:Types>"

var (
	groupWS    = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}
	groupSADP  = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 37020}
	groupDahua = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 251), Port: 37810}
)

// Читает ответы до истечения времени. Windows сообщает о недоступном узле
// ошибкой чтения (WSAECONNRESET), это не повод прекращать поиск.
func receive(c *net.UDPConn, until time.Time, id, anyID string, emit func(Camera)) {
	c.SetReadDeadline(until)
	buf := make([]byte, 65535)
	for time.Now().Before(until) {
		n, peer, e := c.ReadFromUDP(buf)
		if e != nil {
			var ne net.Error
			if errors.Is(e, net.ErrClosed) || errors.As(e, &ne) && ne.Timeout() {
				return
			}
			time.Sleep(time.Millisecond)
			continue
		}
		list := parseReply(buf[:n], id, peer.IP.String())
		if len(list) == 0 && anyID != "" {
			list = parseReply(buf[:n], anyID, peer.IP.String())
		}
		list = append(list, parseSADP(buf[:n])...)
		list = append(list, parseDahua(buf[:n])...)
		for _, dev := range list {
			emit(dev)
		}
	}
}

// Адреса узлов сети для прямого опроса. Крупная сеть урезается до /22 вокруг узла.
func hosts(p netip.Prefix, self netip.Addr) []netip.Addr {
	if p.Bits() < 22 {
		p = netip.PrefixFrom(p.Addr(), 22)
	}
	p = p.Masked()
	var list []netip.Addr
	for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
		if ip != self && (p.Bits() > 30 || ip != p.Addr() && p.Contains(ip.Next())) {
			list = append(list, ip)
		}
	}
	return list
}
func sweep(c *net.UDPConn, list []netip.Addr, id string) {
	msg := wsProbe(id, videoType)
	for i, ip := range list {
		c.WriteToUDPAddrPort(msg, netip.AddrPortFrom(ip, 3702))
		if i%64 == 63 {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func probe(n Network, direct bool, emit func(Camera), warn func(string)) bool {
	report := func(protocol string, e error) { warn(n.Name + " · " + protocol + " · " + e.Error()) }
	ip := net.ParseIP(n.IP).To4()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if e != nil {
		report("UDP", e)
		return false
	}
	defer c.Close()
	if e = selectInterface(c, ip); e != nil {
		report("multicast", e)
		return false
	}
	id := "urn:uuid:" + uuid()
	anyID := "urn:uuid:" + uuid()
	until := time.Now().Add(searchTime)
	var wg sync.WaitGroup
	if nic, e := net.InterfaceByIndex(n.Index); e == nil {
		for _, group := range []*net.UDPAddr{groupSADP, groupDahua} {
			l, e := net.ListenMulticastUDP("udp4", nic, group)
			if e != nil {
				report("UDP "+strconv.Itoa(group.Port), e)
				continue
			}
			defer l.Close()
			wg.Add(1)
			go func() { defer wg.Done(); receive(l, until, id, anyID, emit) }()
		}
	}
	send := func() bool {
		_, e := c.WriteToUDP(wsProbe(id, videoType), groupWS)
		// Часть камер отвечает только на запрос без указания типа.
		_, anyErr := c.WriteToUDP(wsProbe(anyID, ""), groupWS)
		_, hikErr := c.WriteToUDP([]byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>`+strings.ToUpper(uuid())+`</Uuid><Types>inquiry</Types></Probe>`), groupSADP)
		_, dhErr := c.WriteToUDP(dahuaPacket(`{"method":"DHDiscover.search","params":{"mac":"","uni":1}}`+"\n"), groupDahua)
		return e == nil || anyErr == nil || hikErr == nil || dhErr == nil
	}
	if !send() {
		wg.Wait()
		return false
	}
	retry := time.AfterFunc(650*time.Millisecond, func() { send() })
	defer retry.Stop()
	if p, e := netip.ParsePrefix(n.IP + "/" + strings.Split(n.Subnet, "/")[1]); direct && e == nil && (p.Addr().IsPrivate() || p.Addr().IsLinkLocalUnicast()) {
		go sweep(c, hosts(p, p.Addr()), id)
	}
	receive(c, until, id, anyID, emit)
	wg.Wait()
	return true
}

// Подсети за маршрутизатором, указанные пользователем. Multicast туда не проходит.
func parseRanges(list []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, raw := range list {
		p, e := netip.ParsePrefix(raw)
		if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 22 {
			return nil, fmt.Errorf("Подсеть %q не подходит. Нужна частная сеть от /22 до /32, например 192.168.5.0/24.", raw)
		}
		out = append(out, hosts(p, netip.Addr{})...)
	}
	if len(out) > 4096 {
		return nil, errors.New("Слишком много адресов. За один поиск можно опросить до 4096.")
	}
	return out, nil
}
func routed(list []netip.Addr, emit func(Camera)) {
	c, e := net.ListenUDP("udp4", nil)
	if e != nil {
		return
	}
	defer c.Close()
	id := "urn:uuid:" + uuid()
	go sweep(c, list, id)
	receive(c, time.Now().Add(searchTime), id, "", emit)
}

func local(ip netip.Addr, nets []Network) bool {
	for _, n := range nets {
		if p, e := netip.ParsePrefix(n.Subnet); e == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}
func search(ranges []string) (Result, error) { return collect(ranges, true) }
func collect(ranges []string, direct bool) (Result, error) {
	result := Result{Devices: []Camera{}}
	extra, e := parseRanges(ranges)
	if e != nil {
		return result, e
	}
	nets := networks()
	seen := map[string]Camera{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	emit := func(dev Camera) {
		if dev.URL == "" {
			if dev.MAC == "" {
				return
			}
		} else {
			u, e := url.Parse(dev.URL)
			if e != nil {
				return
			}
			ip, e := netip.ParseAddr(u.Hostname())
			if e != nil {
				return
			}
			dev.Foreign = !local(ip, nets)
		}
		mu.Lock()
		defer mu.Unlock()
		seen[dev.Source+dev.MAC+dev.URL] = dev
	}
	for _, nic := range nets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sent := probe(nic, direct, emit, func(message string) { mu.Lock(); result.Warnings = append(result.Warnings, message); mu.Unlock() })
			mu.Lock()
			defer mu.Unlock()
			if sent {
				result.Sent++
			} else {
				result.Failed++
			}
		}()
	}
	if len(extra) > 0 {
		wg.Add(1)
		go func() { defer wg.Done(); routed(extra, emit) }()
	}
	wg.Wait()
	for _, dev := range seen {
		result.Devices = append(result.Devices, dev)
	}
	sort.Slice(result.Devices, func(i, j int) bool {
		a, b := result.Devices[i], result.Devices[j]
		return a.URL+a.Source+a.MAC < b.URL+b.Source+b.MAC
	})
	return result, nil
}
