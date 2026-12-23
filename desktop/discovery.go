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
	ReportedIP                             string
}
type Result struct {
	Devices      []Camera
	Sent, Failed int
	Warnings     []string
	Diagnostics  []string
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
	if xml.Unmarshal(cleanXML(data), &body) != nil || body.val("Header", "RelatesTo") != id {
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
		declared := m.val("XAddrs") == ""
		for _, raw := range strings.Fields(m.val("XAddrs")) {
			if advertised, err := url.Parse(raw); err == nil && advertised.Hostname() == source {
				declared = true
			}
			u, e := endpoint(raw)
			if e != nil || u.Hostname() != source {
				continue
			}
			dev.URL = u.String()
			found = append(found, dev)
		}
		if before == len(found) {
			// Never log into a different host on the strength of a discovery response.
			if a, err := netip.ParseAddr(source); declared && err == nil && a.Is4() && a.IsGlobalUnicast() {
				dev.ReportedIP = a.String()
			}
			if dev.MAC != "" || dev.ReportedIP != "" {
				found = append(found, dev)
			}
		}
	}
	return found
}

func cleanMAC(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) == 12 {
		raw = raw[:2] + ":" + raw[2:4] + ":" + raw[4:6] + ":" + raw[6:8] + ":" + raw[8:10] + ":" + raw[10:]
	}
	hw, e := net.ParseMAC(raw)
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
		// Discovery and eligibility for management are separate decisions.
		if mac != "" && addr.IsGlobalUnicast() {
			return Camera{MAC: mac, ReportedIP: ip}, true
		}
		return Camera{}, false
	}
	if port != 80 {
		u.Host += ":" + strconv.Itoa(port)
	}
	return Camera{URL: u.String(), MAC: mac}, true
}

// Hikvision SADP. Ответ приходит на multicast-группу, поэтому виден и из чужой подсети.
func cleanXML(data []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(bytes.Trim(data, "\x00 \r\n\t"), []byte{0xef, 0xbb, 0xbf}))
}
func parseSADP(data []byte) []Camera {
	var m Node
	if xml.Unmarshal(cleanXML(data), &m) != nil || m.XMLName.Local != "ProbeMatch" {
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
				HttpPort                                         json.RawMessage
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
	port, _ := strconv.Atoi(strings.Trim(string(d.HttpPort), "\""))
	dev, ok := vendorCamera(d.IPv4Address.IPAddress, port, mac)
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
func receive(c *net.UDPConn, until time.Time, id, anyID string, emit func(Camera)) (packets, matched int) {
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
		packets++
		list := parseReply(buf[:n], id, peer.IP.String())
		if len(list) == 0 && anyID != "" {
			list = parseReply(buf[:n], anyID, peer.IP.String())
		}
		list = append(list, parseSADP(buf[:n])...)
		list = append(list, parseDahua(buf[:n])...)
		if len(list) > 0 {
			matched++
		}
		for _, dev := range list {
			emit(dev)
		}
	}
	return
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

func probe(n Network, emit func(Camera), warn, diag func(string)) bool {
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
	sockets := map[int]*net.UDPConn{}
	read := func(conn *net.UDPConn) {
		packets, matched := receive(conn, until, id, anyID, emit)
		diag(fmt.Sprintf("%s · UDP %d · пакетов %d · распознано ответов %d", n.Name, conn.LocalAddr().(*net.UDPAddr).Port, packets, matched))
	}
	nic, err := net.InterfaceByIndex(n.Index)
	if err != nil {
		report("адаптер", err)
	} else {
		for _, group := range []*net.UDPAddr{groupSADP, groupDahua} {
			l, err := net.ListenMulticastUDP("udp4", nic, group)
			if err != nil {
				report("не удалось слушать UDP "+strconv.Itoa(group.Port), err)
				continue
			}
			defer l.Close()
			sockets[group.Port] = l
			wg.Add(1)
			go func() { defer wg.Done(); read(l) }()
		}
	}
	// Use the manufacturer's own discovery socket for both sending and receiving.
	// Keep WS-Discovery on a separate ephemeral port for unicast replies.
	send := func(conn *net.UDPConn, group *net.UDPAddr, msg []byte, label string) bool {
		if _, err := conn.WriteToUDP(msg, group); err != nil {
			report(label, err)
			return false
		}
		return true
	}
	messages := []struct {
		group *net.UDPAddr
		label string
		data  []byte
	}{
		{groupWS, "ONVIF", wsProbe(id, videoType)},
		{groupWS, "WS-Discovery", wsProbe(anyID, "")},
		{groupSADP, "SADP", []byte(`<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>` + strings.ToUpper(uuid()) + `</Uuid><Types>inquiry</Types></Probe>`)},
		{groupDahua, "DHIP", dahuaPacket(`{"method":"DHDiscover.search","params":{"mac":"","uni":0}}` + "\n")},
	}
	var sent bool
	var ports []string
	for _, q := range messages {
		conn := sockets[q.group.Port]
		if conn == nil {
			conn = c
		}
		if !send(conn, q.group, q.data, q.label) {
			continue
		}
		sent = true
		ports = append(ports, fmt.Sprintf("%s %d", q.label, conn.LocalAddr().(*net.UDPAddr).Port))
	}
	diag(n.Name + " · исходящие порты: " + strings.Join(ports, ", "))
	if sent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(650 * time.Millisecond)
			for _, q := range messages {
				// Also support firmware expecting a reply to the sender's dynamic port.
				data := q.data
				if q.group == groupDahua {
					data = dahuaPacket(`{"method":"DHDiscover.search","params":{"mac":"","uni":1}}` + "\n")
				}
				send(c, q.group, data, q.label)
			}
		}()
		read(c)
	}
	wg.Wait()
	return sent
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
func search(ranges []string) (Result, error) {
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
			if ip, e := netip.ParseAddr(dev.ReportedIP); e == nil {
				dev.Foreign = !local(ip, nets)
			}
			if dev.MAC == "" && dev.ReportedIP == "" {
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
		seen[dev.Source+"|"+dev.MAC+"|"+dev.URL+"|"+dev.ReportedIP] = dev
	}
	for _, nic := range nets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sent := probe(nic, emit, func(message string) { mu.Lock(); result.Warnings = append(result.Warnings, message); mu.Unlock() }, func(message string) { mu.Lock(); result.Diagnostics = append(result.Diagnostics, message); mu.Unlock() })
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
