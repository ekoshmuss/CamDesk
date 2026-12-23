package main

import "testing"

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
