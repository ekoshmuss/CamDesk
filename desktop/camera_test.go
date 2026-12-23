package main

import (
	"encoding/xml"
	"io"
	"net/http"
	"strings"
	"testing"
)

type cameraMock func(*http.Request) (*http.Response, error)

func (m cameraMock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func TestManagement(t *testing.T) {
	old := client
	defer func() { client = old }()
	calls := 0
	client = &http.Client{Transport: cameraMock(func(r *http.Request) (*http.Response, error) {
		calls++
		var n Node
		data, _ := io.ReadAll(r.Body)
		if xml.Unmarshal(data, &n) != nil || strings.Contains(string(data), "old-password") {
			t.Fatal("invalid SOAP")
		}
		op := n.get("Body").Children[0]
		name := op.XMLName.Local
		var reply string
		switch name {
		case "GetDeviceInformation":
			reply = "<Manufacturer>Demo</Manufacturer><Model>One</Model>"
		case "GetUsers":
			reply = "<User><Username>admin</Username><UserLevel>Administrator</UserLevel></User>"
		case "GetNetworkInterfaces":
			reply = `<NetworkInterfaces token="eth0"><IPv4><Config><DHCP>true</DHCP><FromDHCP><Address>10.0.0.2</Address><PrefixLength>24</PrefixLength></FromDHCP></Config></IPv4></NetworkInterfaces>`
		case "SetUser":
			if op.val("User", "Password") != "test&<1234" {
				t.Fatal("password")
			}
		case "SetNetworkInterfaces":
			if op.val("NetworkInterface", "IPv4", "Manual", "Address") != "10.0.0.3" || op.val("InterfaceToken") != "eth0" {
				t.Fatal("ip")
			}
			reply = "<RebootNeeded>false</RebootNeeded>"
		default:
			t.Fatal(name)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`<Envelope><Body><` + name + `Response xmlns="` + ns + `">` + reply + "</" + name + "Response></Body></Envelope>"))}, nil
	})}
	q := Request{URL: "10.0.0.2", User: "admin", Password: "old-password", New: "test&<1234", Op: "info"}
	x, e := q.run()
	if e != nil || x.(map[string]string)["brand"] != "Demo" {
		t.Fatal(e)
	}
	q.Op = "password"
	if _, e = q.run(); e != nil {
		t.Fatal(e)
	}
	q.URL = "http://10.0.0.2"
	if _, e = q.run(); e == nil {
		t.Fatal("http password")
	}
	q.Op = "ip"
	q.Address = "10.0.0.3"
	q.Token = "eth0"
	q.Old = "10.0.0.2"
	q.Prefix = 24
	x, e = q.run()
	if e != nil || x != "http://10.0.0.3/onvif/device_service" || calls != 5 {
		t.Fatal(x, e, calls)
	}
}
func TestValidation(t *testing.T) {
	for _, s := range []string{"10.0.0.0", "10.0.0.255", "127.0.0.1", "bad", "8.8.8.8"} {
		if validIP(s, 24) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"http://admin:pw@10.0.0.2", "localhost", "https://example.org", "10.0.0.1:70000"} {
		if _, e := endpoint(s); e == nil {
			t.Fatal(s)
		}
	}
}
