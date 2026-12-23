package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

type Network struct {
	Name, IP, Subnet string
	Index            int
}
type Camera struct {
	URL, Name, Hardware, Source, MAC, Kind, Brand string
	// Foreign: подсеть камеры недоступна компьютеру. Other: камера не из его основной подсети.
	Foreign, Inactive, Other bool
	ReportedIP               string
}
type Result struct {
	Devices      []Camera
	Unconfirmed  []WSResponse
	Sent, Failed int
	Warnings     []string
	Diagnostics  []string
	Joined       []string // чужие подсети, к которым поиск открыл доступ
	Limited      string   // почему чужие подсети не проверены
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
	list, _ := parsePacket(data, id, "", source)
	return list
}

// UUID case and URN notation vary between ONVIF implementations.
// Compare the entire value, never a prefix.
func correlation(id string) string {
	s := strings.ToLower(strings.TrimSpace(id))
	s = strings.TrimPrefix(s, "urn:uuid:")
	s = strings.TrimPrefix(s, "uuid:")
	return strings.TrimSuffix(strings.TrimPrefix(s, "{"), "}")
}

func parsePacket(data []byte, id, anyID, source string) ([]Camera, string) {
	return parseWithReport(data, id, anyID, source, nil)
}

func parseWithReport(data []byte, id, anyID, source string, stats *packetStats) ([]Camera, string) {
	if len(data) >= 8 && string(data[4:8]) == "DHIP" {
		list := parseDahua(data)
		if len(list) == 0 {
			return nil, "DHIP · нет данных устройства"
		}
		return list, "DHIP"
	}
	cleaned := cleanXML(data)
	if len(cleaned) == 0 || cleaned[0] != '<' {
		return nil, "не XML и не DHIP"
	}
	var body Node
	if err := xml.Unmarshal(cleaned, &body); err != nil {
		if strings.Contains(err.Error(), "encoding") {
			return nil, "XML · неподдерживаемая кодировка"
		}
		return nil, "XML · ошибка формата"
	}
	switch body.XMLName.Local {
	case "ProbeMatch":
		list := sadpMatch(body)
		if len(list) == 0 {
			return nil, "SADP · нет пригодного адреса"
		}
		return list, "SADP"
	case "Probe":
		return nil, "запрос обнаружения"
	case "Envelope":
	default:
		return nil, "прочий XML"
	}
	envelope := body.get("Body")
	if envelope.get("Fault").XMLName.Local != "" {
		return nil, "SOAP · ошибка устройства"
	}
	if envelope.get("Probe").XMLName.Local != "" {
		return nil, "WS · запрос"
	}
	matches := envelope.get("ProbeMatches").all("ProbeMatch")
	if len(matches) == 0 {
		return nil, "SOAP · нет ProbeMatch"
	}
	ref := correlation(body.val("Header", "RelatesTo"))
	if ref != "" && ref != correlation(id) && ref != correlation(anyID) {
		return nil, "WS · другой идентификатор запроса"
	}
	knownMatch := false
	var found []Camera
	for _, m := range matches {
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
		// Some devices only advertise their ONVIF service URL.
		for _, raw := range strings.Fields(m.val("XAddrs")) {
			if u, e := url.Parse(raw); e == nil && strings.HasPrefix(strings.ToLower(u.Path), "/onvif/") {
				known = true
			}
		}
		if !known {
			continue
		}
		knownMatch = true
		if ref == "" {
			// Uncorrelated announcements are inventory only, never login targets.
			if a, e := netip.ParseAddr(source); e == nil && a.Is4() && (a.IsPrivate() || a.IsLinkLocalUnicast()) {
				dev.ReportedIP = source
				dev.Source = "ONVIF?"
				found = append(found, dev)
			}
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
	if !knownMatch {
		if stats != nil {
			stats.unconfirmed.observe(source, matches)
		}
		return nil, "WS · нет признаков ONVIF"
	}
	if len(found) == 0 {
		return nil, "ONVIF · адрес службы не совпал с отправителем"
	}
	if ref == "" {
		return found, "ONVIF · без RelatesTo, только просмотр"
	}
	return found, "ONVIF"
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

var encodingName = regexp.MustCompile(`(?i)encoding\s*=\s*["'](utf8|utf-?16(le|be)?)["']`)

func cleanXML(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
		data = data[2:]
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
		data = data[2:]
	case bytes.HasPrefix(data, []byte{'<', 0}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0, '<'}):
		order = binary.BigEndian
	}
	if order != nil {
		units := make([]uint16, len(data)/2)
		for i := range units {
			units[i] = order.Uint16(data[2*i:])
		}
		data = []byte(string(utf16.Decode(units)))
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(bytes.Trim(data, "\x00 \r\n\t"), []byte{0xef, 0xbb, 0xbf}))
	if bytes.HasPrefix(data, []byte("<?xml")) {
		if end := bytes.Index(data, []byte("?>")); end > 0 && end < 256 && encodingName.Match(data[:end]) {
			return append(encodingName.ReplaceAll(data[:end], []byte(`encoding="UTF-8"`)), data[end:]...)
		}
	}
	return data
}
func parseSADP(data []byte) []Camera {
	var m Node
	if xml.Unmarshal(cleanXML(data), &m) != nil || m.XMLName.Local != "ProbeMatch" {
		return nil
	}
	return sadpMatch(m)
}
func sadpMatch(m Node) []Camera {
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
func receive(c *net.UDPConn, until time.Time, id, anyID string, emit func(Camera)) (int, int) {
	return receiveReport(c, until, id, anyID, emit, nil)
}
func receiveReport(c *net.UDPConn, until time.Time, id, anyID string, emit func(Camera), stats *packetStats) (packets, matched int) {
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
		list, kind := parseWithReport(buf[:n], id, anyID, peer.IP.String(), stats)
		if stats != nil {
			stats.add(peer, kind)
		}
		if len(list) > 0 {
			matched++
		}
		for _, dev := range list {
			emit(dev)
		}
	}
	return
}

// Адреса узлов сети для прямого опроса. Крупная сеть урезается до /24 вокруг узла.
func hosts(p netip.Prefix, self netip.Addr) []netip.Addr {
	if p.Bits() < 24 {
		p = netip.PrefixFrom(p.Addr(), 24)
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

func probe(n Network, emit func(Camera), warn, diag func(string), inventory func(wsInventory)) bool {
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
		stats := newPacketStats()
		packets, matched := receiveReport(conn, until, id, anyID, emit, stats)
		inventory(stats.unconfirmed)
		if packets > 0 {
			diag(n.Name + " · разбор UDP " + strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port) + " · " + stats.summary())
		}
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
		// Прямой запрос находит камеры, до которых multicast не доходит, и заполняет таблицу MAC.
		if p, e := netip.ParsePrefix(n.IP + "/" + strings.Split(n.Subnet, "/")[1]); e == nil && (p.Addr().IsPrivate() || p.Addr().IsLinkLocalUnicast()) {
			wg.Add(1)
			go func() { defer wg.Done(); sweep(c, hosts(p, p.Addr()), id) }()
		}
		read(c)
	}
	wg.Wait()
	return sent
}

func local(ip netip.Addr, nets []Network) bool {
	for _, n := range nets {
		if p, e := netip.ParsePrefix(n.Subnet); e == nil && p.Contains(ip) {
			return true
		}
	}
	return false
}

// Заполняются в Windows. reveal даёт компьютеру адреса в чужих подсетях сегмента и возвращает
// функцию ожидания, neighbors возвращает известные системе пары IP и MAC.
var (
	reveal    func() (func() error, error)
	neighbors = func() map[string]string { return nil }
)

// Подсети, добавленные поиском. Нужны, чтобы и при повторном поиске отличать их от основных.
var joined = map[string]bool{}

func pass(nets []Network, result *Result, unconfirmed wsInventory, emit func(Camera)) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	add := func(list *[]string) func(string) {
		return func(message string) { mu.Lock(); *list = append(*list, message); mu.Unlock() }
	}
	for _, nic := range nets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sent := probe(nic, emit, add(&result.Warnings), add(&result.Diagnostics), func(batch wsInventory) { mu.Lock(); defer mu.Unlock(); unconfirmed.merge(batch) })
			mu.Lock()
			defer mu.Unlock()
			if sent {
				result.Sent++
			} else {
				result.Failed++
			}
		}()
	}
	wg.Wait()
}
func (c Camera) host() string {
	if u, e := url.Parse(c.URL); e == nil && c.URL != "" {
		return u.Hostname()
	}
	return c.ReportedIP
}

func search() (Result, error) {
	result := Result{Devices: []Camera{}}
	nets := networks()
	seen := map[string]Camera{}
	unconfirmed := wsInventory{}
	var mu sync.Mutex
	emit := func(dev Camera) {
		if dev.host() == "" && dev.MAC == "" {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		seen[dev.Source+"|"+dev.MAC+"|"+dev.URL+"|"+dev.ReportedIP] = dev
	}
	var wait func() error
	if reveal != nil {
		var e error
		if wait, e = reveal(); e != nil {
			result.Warnings = append(result.Warnings, e.Error())
			result.Limited = e.Error()
		}
	}
	pass(nets, &result, unconfirmed, emit)
	if wait != nil {
		if e := wait(); e != nil {
			result.Warnings = append(result.Warnings, e.Error())
			result.Limited = e.Error()
		}
		known := map[string]bool{}
		for _, n := range nets {
			known[n.IP] = true
		}
		var extra []Network
		for _, n := range networks() {
			if !known[n.IP] {
				extra = append(extra, n)
				joined[n.IP] = true
				result.Diagnostics = append(result.Diagnostics, "Найдена подсеть "+n.Subnet+" · временный адрес компьютера "+n.IP)
			}
		}
		if len(extra) > 0 {
			sent := result.Sent
			pass(extra, &result, unconfirmed, emit)
			result.Sent = sent
			nets = append(nets, extra...)
		}
	}
	var base []Network
	for _, n := range nets {
		if joined[n.IP] {
			result.Joined = append(result.Joined, n.Subnet)
		} else {
			base = append(base, n)
		}
	}
	macs := neighbors()
	owners := map[string]int{}
	for _, mac := range macs {
		owners[mac]++
	}
	for ip, mac := range macs {
		// Маршрутизатор отвечает за много чужих адресов. Две записи бывают и у камеры после смены IP.
		if owners[mac] > 4 {
			delete(macs, ip)
		}
	}
	hosts, owned := map[string]bool{}, map[string]bool{}
	for _, dev := range seen {
		ip := dev.host()
		hosts[ip] = true
		delete(unconfirmed, ip)
		if dev.MAC == "" {
			dev.MAC = macs[ip]
		}
		owned[dev.MAC] = true
		result.Devices = append(result.Devices, dev)
	}
	// Камера с выключенным ONVIF не отвечает на поиск, но её производитель виден по MAC.
	for ip, mac := range macs {
		if a, e := netip.ParseAddr(ip); e != nil || hosts[ip] || owned[mac] || !local(a, nets) {
			continue
		}
		if brand := brandOf("", "", mac); brand != "" {
			if dev, ok := vendorCamera(ip, 80, mac); ok {
				dev.Source = "MAC"
				result.Devices = append(result.Devices, dev)
				delete(unconfirmed, ip)
			}
		}
	}
	for i := range result.Devices {
		dev := &result.Devices[i]
		if ip, e := netip.ParseAddr(dev.host()); e == nil {
			dev.Foreign, dev.Other = !local(ip, nets), !local(ip, base)
		}
	}
	describe(result.Devices)
	result.Unconfirmed = unconfirmed.rows()
	sort.Slice(result.Devices, func(i, j int) bool {
		a, b := result.Devices[i], result.Devices[j]
		return a.URL+a.Source+a.MAC < b.URL+b.Source+b.MAC
	})
	return result, nil
}

// Определяет бренд. Если по ответу и MAC он неизвестен, спрашивает камеру без логина и пароля:
// часть моделей сообщает производителя открыто.
func describe(list []Camera) {
	var wg sync.WaitGroup
	for i := range list {
		dev := &list[i]
		if dev.Source == "SADP" || dev.Source == "DHIP" {
			dev.Brand = dev.Name // протокол самого производителя
			if b := brandOf(dev.Name, dev.Hardware, ""); b != "" {
				dev.Brand = b
			}
			continue
		}
		dev.Brand = brandOf(dev.Name, dev.Hardware, dev.MAC)
		if dev.Brand != "" || dev.Foreign || dev.Source != "ONVIF" || dev.URL == "" {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := Request{URL: dev.URL}.post("GetDeviceInformation", "", "")
			if e != nil {
				return
			}
			defer r.Body.Close()
			var root Node
			if xml.NewDecoder(io.LimitReader(r.Body, 512000)).Decode(&root) != nil {
				return
			}
			n := root.get("Body", "GetDeviceInformationResponse")
			if maker := n.val("Manufacturer"); len(maker) <= 160 {
				dev.Brand = maker
			}
			if model := n.val("Model"); model != "" && len(model) <= 160 {
				dev.Hardware = model
			}
		}()
	}
	wg.Wait()
}

// Log only aggregate counts, without addresses, identifiers or packet contents.
type packetStats struct {
	unconfirmed wsInventory
	sources     map[string]bool
	kinds       map[string]int
}

func newPacketStats() *packetStats {
	return &packetStats{wsInventory{}, map[string]bool{}, map[string]int{}}
}
func (s *packetStats) add(peer *net.UDPAddr, kind string) {
	if len(s.sources) < 1024 {
		s.sources[peer.IP.String()] = true
	}
	port := map[int]string{3702: "3702", 37020: "37020", 37810: "37810"}[peer.Port]
	if port == "" {
		port = "другой"
	}
	s.kinds["порт "+port+" / "+kind]++
}
func (s *packetStats) summary() string {
	var parts []string
	for k, n := range s.kinds {
		parts = append(parts, fmt.Sprintf("%s × %d", k, n))
	}
	sort.Strings(parts)
	return fmt.Sprintf("IP-источников %d · %s", len(s.sources), strings.Join(parts, ", "))
}
