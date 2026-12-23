package main

import (
	"net/netip"
	"testing"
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
