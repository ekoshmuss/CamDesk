package main

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestReply(t *testing.T) {
	data := []byte(`<s:Envelope xmlns:s="soap"><s:Header><RelatesTo>id</RelatesTo></s:Header><s:Body><ProbeMatches><ProbeMatch><Scopes>onvif://www.onvif.org/name/Camera%20A onvif://www.onvif.org/hardware/ABC</Scopes><XAddrs>http://192.168.55.20/onvif/device_service https://192.168.55.20:8443/onvif/device_service http://192.168.55.21</XAddrs></ProbeMatch></ProbeMatches></s:Body></s:Envelope>`)
	valid := parseReply(data, "id", "192.168.55.20")
	if len(valid) != 2 || valid[0].Name != "Camera A" || valid[1].Hardware != "ABC" {
		t.Fatal(valid)
	}
	if len(parseReply(data, "other", "192.168.55.20")) != 0 || len(parseReply(data, "id", "192.168.55.22")) != 0 {
		t.Fatal("unrelated reply")
	}
}

func TestVendorReplies(t *testing.T) {
	hik := parseSADP([]byte(`<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Uuid>A</Uuid><Types>inquiry</Types><DeviceDescription>DS-2CD2032-I</DeviceDescription><HttpPort>80</HttpPort><MAC>aa-bb-cc-dd-ee-ff</MAC><IPv4Address>192.168.1.64</IPv4Address><Activated>false</Activated></ProbeMatch>`))
	if len(hik) != 1 || hik[0].URL != "http://192.168.1.64/onvif/device_service" || !hik[0].Inactive || hik[0].Hardware != "DS-2CD2032-I" {
		t.Fatal(hik)
	}
	if parseSADP([]byte(`<Probe><Types>inquiry</Types></Probe>`)) != nil || parseSADP([]byte(`<ProbeMatch><IPv4Address>8.8.8.8</IPv4Address></ProbeMatch>`)) != nil {
		t.Fatal("unexpected SADP")
	}
	dh := parseDahua(dahuaPacket(`{"mac":"aa:bb:cc:dd:ee:01","method":"client.notifyDevInfo","params":{"deviceInfo":{"IPv4Address":{"IPAddress":"192.168.1.108"},"DeviceType":"IPC-HDW","HttpPort":8080}}}` + "\n\x00"))
	if len(dh) != 1 || dh[0].URL != "http://192.168.1.108:8080/onvif/device_service" || dh[0].Name != "Dahua" || dh[0].MAC == "" {
		t.Fatal(dh)
	}
	if parseDahua([]byte("short")) != nil {
		t.Fatal("short packet")
	}
}
func TestRanges(t *testing.T) {
	list, e := parseRanges([]string{"192.168.5.0/24", "10.0.7.9/32"})
	if e != nil || len(list) != 255 {
		t.Fatal(len(list), e)
	}
	for _, s := range []string{"8.8.8.0/24", "10.0.0.0/8", "abc"} {
		if _, e := parseRanges([]string{s}); e == nil {
			t.Fatal(s)
		}
	}
	if n := len(hosts(netip.MustParsePrefix("10.1.2.3/16"), netip.MustParseAddr("10.1.2.3"))); n != 1021 {
		t.Fatal(n)
	}
	nets := []Network{{Subnet: "192.168.0.0/24"}}
	if !local(netip.MustParseAddr("192.168.0.7"), nets) || local(netip.MustParseAddr("192.168.1.7"), nets) {
		t.Fatal("local")
	}
}

func TestMACOnly(t *testing.T) {
	for _, ip := range []string{"", "0.0.0.0", "255.255.255.255"} {
		hik := parseSADP([]byte("<ProbeMatch><MAC>AA-BB-CC-DD-EE-01</MAC><IPv4Address>" + ip + "</IPv4Address></ProbeMatch>"))
		if len(hik) != 1 || hik[0].MAC != "aa:bb:cc:dd:ee:01" || hik[0].URL != "" {
			t.Fatal(hik)
		}
	}
	for _, mac := range []string{"", "00:00:00:00:00:00", "ff-ff-ff-ff-ff-ff", "garbage"} {
		if got := parseSADP([]byte("<ProbeMatch><MAC>" + mac + "</MAC></ProbeMatch>")); len(got) != 0 {
			t.Fatal(got)
		}
	}
	dh := parseDahua(dahuaPacket(`{"method":"client.notifyDevInfo","params":{"deviceInfo":{"MacAddress":"aa:bb:cc:dd:ee:02","DeviceClass":"NVR"}}}`))
	if len(dh) != 1 || dh[0].MAC != "aa:bb:cc:dd:ee:02" || dh[0].Kind != "Регистратор" || dh[0].URL != "" {
		t.Fatal(dh)
	}
}
func TestRecorder(t *testing.T) {
	data := []byte(`<Envelope><Header><RelatesTo>request</RelatesTo></Header><Body><ProbeMatches><ProbeMatch><Types>tdn:NetworkVideoStorage</Types><XAddrs>http://10.0.1.3/onvif/device_service</XAddrs></ProbeMatch></ProbeMatches></Body></Envelope>`)
	if found := parseReply(data, "request", "10.0.1.3"); len(found) != 1 || found[0].Kind != "Регистратор" {
		t.Fatal(found)
	}
	if len(parseReply(data, "req", "10.0.1.3")) != 0 {
		t.Fatal("partial ID")
	}
}

func TestSegmentReplies(t *testing.T) {
	// Loopback only. The addresses advertised by the fixtures aren't contacted.
	receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := net.DialUDP("udp4", nil, receiver.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for _, packet := range [][]byte{
		[]byte("\xef\xbb\xbf<ProbeMatch><IPv4Address>192.168.70.10</IPv4Address><MAC>AABBCCDDEE01</MAC></ProbeMatch>\x00"),
		dahuaPacket(`{"method":"client.notifyDevInfo","params":{"deviceInfo":{"DeviceType":"NVR","HttpPort":"8088","IPv4Address":{"IPAddress":"10.200.7.45"}}}}`),
		[]byte("<Probe/>"),
	} {
		if _, err = sender.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	var got []Camera
	n, m := receive(receiver, time.Now().Add(350*time.Millisecond), "one", "two", func(d Camera) { got = append(got, d) })
	if n != 3 || m != 2 || len(got) != 2 || got[0].MAC != "aa:bb:cc:dd:ee:01" || got[1].URL != "http://10.200.7.45:8088/onvif/device_service" {
		t.Fatal(n, m, got)
	}
}
func TestInventoryOnly(t *testing.T) {
	got := parseSADP([]byte("<ProbeMatch><IPv4Address>192.0.2.45</IPv4Address><MAC>aa-bb-cc-dd-ee-02</MAC></ProbeMatch>"))
	if len(got) != 1 || got[0].URL != "" || got[0].ReportedIP != "192.0.2.45" {
		t.Fatal(got)
	}
}

func TestDiscoveryFormats(t *testing.T) {
	const id = "urn:uuid:12345678-abcd-4123-9654-123456789abc"
	const ip = "192.168.10.8"
	packet := func(ref string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF8"?><Envelope><Header><RelatesTo>` + ref + `</RelatesTo></Header><Body><ProbeMatches><ProbeMatch><Types>tds:Device</Types><XAddrs>http://192.168.10.8/onvif/device_service</XAddrs></ProbeMatch></ProbeMatches></Body></Envelope>`)
	}
	for _, ref := range []string{id, "UUID:12345678-ABCD-4123-9654-123456789ABC", "{12345678-abcd-4123-9654-123456789abc}"} {
		list, why := parsePacket(packet(ref), "different", id, ip)
		if len(list) != 1 || list[0].URL == "" {
			t.Fatal(why, list)
		}
	}
	list, why := parsePacket(packet(""), id, "", ip)
	if len(list) != 1 || list[0].URL != "" || list[0].ReportedIP != ip {
		t.Fatal(why, list)
	}
	if list, _ := parsePacket(packet(id+"-other"), id, "", ip); len(list) != 0 {
		t.Fatal(list)
	}
	var wide = []byte{255, 254}
	for _, b := range packet(id) {
		wide = append(wide, b, 0)
	}
	if list, why := parsePacket(wide, id, "", ip); len(list) != 1 {
		t.Fatal(why)
	}
}
func TestRejectedPacketCounts(t *testing.T) {
	s := newPacketStats()
	for i := 0; i < 24; i++ {
		body := []byte(`<Envelope><Header><RelatesTo>test</RelatesTo></Header><Body><ProbeMatches><ProbeMatch><Types>Printer</Types></ProbeMatch></ProbeMatches></Body></Envelope>`)
		list, why := parsePacket(body, "test", "", "192.168.0.10")
		if len(list) > 0 {
			t.Fatal("non-camera accepted")
		}
		s.add(&net.UDPAddr{IP: net.IPv4(192, 168, 0, byte(10+i%3)), Port: 3702}, why)
	}
	if s.summary() != "IP-источников 3 · порт 3702 / WS · нет признаков ONVIF × 24" {
		t.Fatal(s.summary())
	}
}
