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
