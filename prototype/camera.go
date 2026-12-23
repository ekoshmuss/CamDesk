package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Request struct {
	Op, URL, User, Password, New, Address, Token, Old string
	Prefix                                            int
}
type Node struct {
	XMLName  xml.Name
	Token    string `xml:"token,attr"`
	Value    string `xml:",chardata"`
	Children []Node `xml:",any"`
}

func (n Node) all(name string) (out []Node) {
	for _, v := range n.Children {
		if v.XMLName.Local == name {
			out = append(out, v)
		}
	}
	return
}
func (n Node) get(path ...string) Node {
	for _, p := range path {
		a := n.all(p)
		if len(a) == 0 {
			return Node{}
		}
		n = a[0]
	}
	return n
}
func (n Node) val(path ...string) string { return strings.TrimSpace(n.get(path...).Value) }
func escape(s string) string             { var b bytes.Buffer; xml.EscapeText(&b, []byte(s)); return b.String() }
func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func endpoint(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, e := url.Parse(raw)
	bad := errors.New("Укажите IPv4 камеры и при необходимости порт.")
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, bad
	}
	ip, e := netip.ParseAddr(u.Hostname())
	if e != nil || !ip.Is4() || !(ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		return nil, errors.New("Требуется частный IPv4 камеры или адрес 169.254.x.x.")
	}
	if u.Port() != "" {
		p, e := strconv.Atoi(u.Port())
		if e != nil || p < 1 || p > 65535 {
			return nil, bad
		}
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/onvif/device_service"
	}
	return u, nil
}

const ns = "http://www.onvif.org/ver10/device/wsdl"

var client = &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (q Request) call(op, body string) (Node, error) {
	var root Node
	nonce := random(20)
	now := time.Now().UTC().Format(time.RFC3339)
	hash := sha1.Sum(append(nonce, []byte(now+q.Password)...))
	enc := base64.StdEncoding.EncodeToString
	msg := fmt.Sprintf(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:d="%s" xmlns:t="http://www.onvif.org/ver10/schema" xmlns:w="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><s:Header><w:Security s:mustUnderstand="true"><w:UsernameToken><w:Username>%s</w:Username><w:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">%s</w:Password><w:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">%s</w:Nonce><u:Created>%s</u:Created></w:UsernameToken></w:Security></s:Header><s:Body><d:%s>%s</d:%s></s:Body></s:Envelope>`, ns, escape(q.User), enc(hash[:]), enc(nonce), now, op, body, op)
	r, e := client.Post(q.URL, `application/soap+xml; charset=utf-8; action="`+ns+"/"+op+`"`, strings.NewReader(msg))
	if e != nil {
		return root, errors.New("Нет подтверждения. Проверьте маршрут, порт и доверие к сертификату HTTPS. После записи проверьте настройки камеры.")
	}
	defer r.Body.Close()
	e = xml.NewDecoder(io.LimitReader(r.Body, 512000)).Decode(&root)
	b := root.get("Body")
	if r.StatusCode == 401 || r.StatusCode == 403 || strings.Contains(b.get("Fault").val("Reason", "Text"), "Authorized") {
		return Node{}, errors.New("Доступ запрещён. Проверьте учётную запись ONVIF, права и время камеры.")
	}
	result := b.get(op + "Response")
	if e != nil || r.StatusCode/100 != 2 || result.XMLName.Space != ns {
		return Node{}, fmt.Errorf("%s не подтверждён (HTTP %d). Проверьте права и поддержку операции в прошивке.", op, r.StatusCode)
	}
	return result, nil
}

type Adapter struct {
	Token, Name, Address string
	Prefix               int
}

func (q Request) adapters() ([]Adapter, error) {
	n, e := q.call("GetNetworkInterfaces", "")
	if e != nil {
		return nil, e
	}
	a := []Adapter{}
	for _, v := range n.all("NetworkInterfaces") {
		c := v.get("IPv4", "Config")
		m := c.get("Manual")
		if c.val("DHCP") == "true" || c.val("DHCP") == "1" {
			m = c.get("FromDHCP")
		}
		if len(c.all("Manual")) > 1 || v.Token == "" {
			continue
		}
		p, _ := strconv.Atoi(m.val("PrefixLength"))
		u, _ := url.Parse(q.URL)
		if m.val("Address") == u.Hostname() {
			a = append(a, Adapter{v.Token, v.val("Info", "Name"), m.val("Address"), p})
		}
	}
	return a, nil
}
func validIP(s string, p int) bool {
	ip, e := netip.ParseAddr(s)
	if e != nil || !ip.Is4() || !ip.IsPrivate() || p < 1 || p > 30 {
		return false
	}
	network := netip.PrefixFrom(ip, p).Masked()
	return network.Addr() != ip && network.Contains(ip.Next())
}
func (q Request) run() (any, error) {
	if q.Op == "discover" {
		return discover()
	}
	u, e := endpoint(q.URL)
	if e != nil {
		return nil, e
	}
	q.URL = u.String()
	if q.User == "" || q.Password == "" {
		return nil, errors.New("Введите логин и действующий пароль.")
	}
	switch q.Op {
	case "info":
		n, e := q.call("GetDeviceInformation", "")
		if e != nil {
			return nil, e
		}
		return map[string]string{"brand": n.val("Manufacturer"), "model": n.val("Model"), "serial": n.val("SerialNumber"), "firmware": n.val("FirmwareVersion")}, nil
	case "interfaces":
		return q.adapters()
	case "password":
		if u.Scheme != "https" {
			return nil, errors.New("Для передачи нового пароля нужен HTTPS с доверенным сертификатом.")
		}
		if len(q.New) < 8 || q.New == q.Password {
			return nil, errors.New("Укажите другой пароль длиной от 8 байт.")
		}
		n, e := q.call("GetUsers", "")
		if e != nil {
			return nil, e
		}
		for _, v := range n.all("User") {
			if v.val("Username") == q.User && v.val("UserLevel") == "Administrator" {
				_, e = q.call("SetUser", "<d:User><t:Username>"+escape(q.User)+"</t:Username><t:Password>"+escape(q.New)+"</t:Password><t:UserLevel>Administrator</t:UserLevel></d:User>")
				return "Камера приняла пароль. Войдите с новым паролем.", e
			}
		}
		return nil, errors.New("Нужна учётная запись администратора ONVIF.")
	case "ip":
		if !validIP(q.Address, q.Prefix) || q.Address == u.Hostname() {
			return nil, errors.New("Нужен новый частный IPv4 узла и префикс от 1 до 30.")
		}
		a, e := q.adapters()
		if e != nil {
			return nil, e
		}
		if len(a) != 1 || a[0].Token != q.Token || a[0].Address != q.Old {
			return nil, errors.New("Обновите сведения о сетевом интерфейсе.")
		}
		n, e := q.call("SetNetworkInterfaces", fmt.Sprintf(`<d:InterfaceToken>%s</d:InterfaceToken><d:NetworkInterface><t:IPv4><t:Enabled>true</t:Enabled><t:Manual><t:Address>%s</t:Address><t:PrefixLength>%d</t:PrefixLength></t:Manual><t:DHCP>false</t:DHCP></t:IPv4></d:NetworkInterface>`, escape(q.Token), q.Address, q.Prefix))
		if e != nil {
			return nil, e
		}
		return strings.Replace(q.URL, u.Hostname(), q.Address, 1), nilIfKnown(n)
	}
	return nil, errors.New("Неизвестная операция.")
}
func nilIfKnown(n Node) error {
	if n.val("RebootNeeded") == "true" || n.val("RebootNeeded") == "1" {
		return errors.New("Адрес принят. Для применения перезагрузите камеру и добавьте новый адрес.")
	}
	return nil
}
