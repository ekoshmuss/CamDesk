package main

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Имитация камеры: проверяет подпись входа, хранит пользователей и адрес.
type fakeCamera struct {
	t          *testing.T
	host       string
	users      map[string]string
	clock      time.Duration
	reboot     bool
	keepOld    bool
	httpDigest bool
	silentMove bool
	ops        []string
}

func (c *fakeCamera) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Hostname() != c.host || r.URL.Scheme != "http" {
		return nil, errors.New("unreachable")
	}
	data, _ := io.ReadAll(r.Body)
	var n Node
	if e := xml.Unmarshal(data, &n); e != nil {
		c.t.Fatal(e)
	}
	op := n.get("Body").Children[0]
	name := op.XMLName.Local
	c.ops = append(c.ops, name)
	answer := func(code int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`<Envelope><Body>` + body + `</Body></Envelope>`))}, nil
	}
	good := func(body string) (*http.Response, error) {
		return answer(200, "<"+name+`Response xmlns="`+ns+`">`+body+"</"+name+"Response>")
	}
	if name == "GetSystemDateAndTime" {
		now := time.Now().UTC().Add(c.clock)
		return good(fmt.Sprintf("<SystemDateAndTime><UTCDateTime><Time><Hour>%d</Hour><Minute>%d</Minute><Second>%d</Second></Time><Date><Year>%d</Year><Month>%d</Month><Day>%d</Day></Date></UTCDateTime></SystemDateAndTime>", now.Hour(), now.Minute(), now.Second(), now.Year(), now.Month(), now.Day()))
	}
	token := n.get("Header", "Security", "UsernameToken")
	user := token.val("Username")
	pass, known := c.users[user]
	if c.httpDigest {
		hash := func(s string) string { return fmt.Sprintf("%x", md5.Sum([]byte(s))) }
		f := map[string]string{}
		for _, m := range challengeField.FindAllStringSubmatch(r.Header.Get("Authorization"), -1) {
			f[m[1]] = m[2] + m[3]
		}
		want := hash(hash(user+":cam:"+pass) + ":n1:" + f["nc"] + ":" + f["cnonce"] + ":auth:" + hash("POST:/onvif/device_service"))
		if f["response"] != want {
			res, _ := answer(401, "")
			res.Header.Set("WWW-Authenticate", `Digest realm="cam", qop="auth", nonce="n1", algorithm=MD5`)
			return res, nil
		}
	} else {
		created, e := time.Parse(time.RFC3339, token.val("Created"))
		nonce, _ := base64.StdEncoding.DecodeString(token.val("Nonce"))
		sum := sha1.Sum(append(nonce, []byte(token.val("Created")+pass)...))
		drift := created.Sub(time.Now().Add(c.clock)).Abs()
		if e != nil || !known || drift > 5*time.Second || base64.StdEncoding.EncodeToString(sum[:]) != token.val("Password") {
			return answer(400, "<Fault><Code><Value>Sender</Value><Subcode><Value>ter:NotAuthorized</Value></Subcode></Code></Fault>")
		}
	}
	switch name {
	case "GetDeviceInformation":
		return good("<Manufacturer>Demo</Manufacturer><Model>One</Model><SerialNumber>S1</SerialNumber>")
	case "GetUsers":
		list := ""
		for u := range c.users {
			list += "<User><Username>" + escape(u) + "</Username><UserLevel>Administrator</UserLevel></User>"
		}
		return good(list)
	case "SetUser", "CreateUsers":
		c.users[op.val("User", "Username")] = op.val("User", "Password")
		return good("")
	case "DeleteUsers":
		if c.keepOld {
			return answer(400, "<Fault><Reason><Text>Fixed user</Text></Reason></Fault>")
		}
		delete(c.users, op.val("Username"))
		return good("")
	case "GetNetworkInterfaces":
		return good(`<NetworkInterfaces token="eth0"><IPv4><Config><DHCP>true</DHCP><FromDHCP><Address>` + c.host + `</Address><PrefixLength>24</PrefixLength></FromDHCP></Config></IPv4></NetworkInterfaces>`)
	case "SetNetworkInterfaces":
		c.host = op.val("NetworkInterface", "IPv4", "Manual", "Address")
		if c.silentMove {
			return nil, errors.New("timeout")
		}
		if c.reboot {
			c.host = "10.0.0.2" // новый адрес появится после перезагрузки
			return good("<RebootNeeded>true</RebootNeeded>")
		}
		return good("<RebootNeeded>false</RebootNeeded>")
	case "SystemReboot":
		c.host = "10.0.0.3"
		return good("<Message>ok</Message>")
	}
	c.t.Fatal(name)
	return nil, nil
}
func setup(t *testing.T) (*fakeCamera, Request) {
	c := &fakeCamera{t: t, host: "10.0.0.2", users: map[string]string{"admin": "old-password"}}
	oldClient, oldNets, oldBusy, oldPause := client, networks, occupied, pollPause
	t.Cleanup(func() { client, networks, occupied, pollPause = oldClient, oldNets, oldBusy, oldPause })
	client = &http.Client{Transport: c}
	networks = func() []Network { return []Network{{Name: "lan", IP: "10.0.0.9", Subnet: "10.0.0.0/24"}} }
	occupied = func(string) bool { return false }
	pollPause = time.Millisecond
	return c, Request{URL: "http://10.0.0.2", User: "admin", Password: "old-password"}
}
func TestLogin(t *testing.T) {
	c, q := setup(t)
	c.clock = -5 * 365 * 24 * time.Hour // часы камеры сбиты
	q.Op = "info"
	q.URL = "https://10.0.0.2"
	q.URLs = []string{"http://10.0.0.2"}
	x, e := q.run()
	if e != nil || x.(map[string]string)["brand"] != "Demo" || x.(map[string]string)["URL"] != "http://10.0.0.2/onvif/device_service" {
		t.Fatal(x, e)
	}
	c.httpDigest = true
	if _, e = q.run(); e != nil {
		t.Fatal("digest", e)
	}
	for _, c.httpDigest = range []bool{true, false} {
		c.ops = nil
		q.Password = "wrong"
		q.URL, q.URLs = "http://10.0.0.2", []string{"http://10.0.0.2:8080"}
		if _, e = q.run(); !errors.Is(e, errAccess) {
			t.Fatal(e)
		}
	}
}
func TestAccount(t *testing.T) {
	c, q := setup(t)
	q.Op = "account"
	q.New = "test&<1234"
	if _, e := q.run(); e == nil || c.users["admin"] != "old-password" {
		t.Fatal("http without consent")
	}
	q.Plain = true
	if _, e := q.run(); e != nil || c.users["admin"] != q.New {
		t.Fatal(e)
	}
	q.Password, q.New, q.NewUser, q.DropOld = q.New, "second-1234", "operator", true
	x, e := q.run()
	if e != nil || len(c.users) != 1 || c.users["operator"] != "second-1234" || x.(map[string]string)["user"] != "operator" {
		t.Fatal(x, e, c.users)
	}
	c.keepOld = true
	q.User, q.Password, q.New, q.NewUser = "operator", "second-1234", "third-12345", "root"
	x, e = q.run()
	if e != nil || len(c.users) != 2 || !strings.Contains(x.(map[string]string)["message"], "удалить не дала") {
		t.Fatal(x, e)
	}
	q.User, q.Password, q.New, q.NewUser = "root", "third-12345", "fourth-1234", "operator"
	if _, e = q.run(); e == nil || c.users["operator"] != "second-1234" {
		t.Fatal("existing user overwritten")
	}
}
func TestMove(t *testing.T) {
	for _, kind := range []string{"plain", "reboot", "silent"} {
		c, q := setup(t)
		c.reboot, c.silentMove = kind == "reboot", kind == "silent"
		q.Op, q.Address, q.Token, q.Old, q.Prefix = "ip", "10.0.0.3", "eth0", "10.0.0.2", 24
		x, e := q.run()
		if e != nil || x.(map[string]string)["URL"] != "http://10.0.0.3/onvif/device_service" {
			t.Fatal(kind, x, e)
		}
	}
	c, q := setup(t)
	q.Op, q.Address, q.Token, q.Old, q.Prefix = "ip", "10.0.0.3", "eth0", "10.0.0.2", 24
	occupied = func(string) bool { return true }
	if _, e := q.run(); e == nil || c.host != "10.0.0.2" {
		t.Fatal("occupied address")
	}
	q.Address = "192.168.7.3"
	x, e := q.run()
	if e != nil || !strings.Contains(x.(map[string]string)["message"], "другой подсети") {
		t.Fatal(x, e)
	}
}
func TestSelfSigned(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	s := httptest.NewTLSServer(handler)
	defer s.Close()
	host := strings.TrimPrefix(s.URL, "https://")
	defer forget("127.0.0.1")
	q := Request{URL: s.URL}
	r, e := q.post("X", "", "")
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	client.CloseIdleConnections()
	pins.Store(host, [32]byte{1})
	if _, e = q.post("X", "", ""); !errors.Is(e, errPin) {
		t.Fatal("changed certificate", e)
	}
	forget("127.0.0.1")
	if r, e = q.post("X", "", ""); e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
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
	if a, e := addresses("10.0.0.2:8000"); e != nil || len(a) != 2 || a[1] != "http://10.0.0.2:8000/onvif/device_service" {
		t.Fatal(a, e)
	}
	if a, e := addresses("http://10.0.0.2"); e != nil || len(a) != 1 {
		t.Fatal(a, e)
	}
	for _, s := range []string{"8.8.8.8/24", "192.168.1.255/24", "10.0.0.1/8", "x"} {
		if _, _, e := parseAccess("3", []string{s}); e == nil {
			t.Fatal(s)
		}
	}
	if n, a, e := parseAccess("3", []string{"192.168.1.249/24"}); e != nil || n != 3 || len(a) != 1 {
		t.Fatal(n, a, e)
	}
}
