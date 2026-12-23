package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Request struct {
	Op, URL, User, Password, New, NewUser, Address, Token, Old string
	URLs                                                       []string
	Prefix                                                     int
	Plain, DropOld                                             bool
	skew                                                       time.Duration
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

// Камеры почти всегда используют самоподписанный сертификат. Он принимается при первом
// подключении и запоминается до закрытия программы, подмена в течение сеанса отклоняется.
var pins sync.Map

func forget(host string) {
	pins.Range(func(k, _ any) bool {
		if h, _, e := net.SplitHostPort(k.(string)); e == nil && h == host {
			pins.Delete(k)
		}
		return true
	})
}
func dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	var suites []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		suites = append(suites, c.ID)
	}
	d := tls.Dialer{Config: &tls.Config{
		InsecureSkipVerify: true, // проверка ниже, по отпечатку
		MinVersion:         tls.VersionTLS10,
		CipherSuites:       suites,
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if old, seen := pins.LoadOrStore(addr, sum); seen && old != sum {
				return errPin
			}
			return nil
		},
	}}
	return d.DialContext(ctx, network, addr)
}

var errPin = errors.New("Сертификат камеры изменился с начала сеанса. Убедитесь, что это та же камера, и перезапустите CamDesk.")
var errAccess = errors.New("Доступ запрещён. Проверьте логин, пароль и права пользователя ONVIF. В некоторых камерах ONVIF включается отдельно и имеет своих пользователей.")

type netError struct{ error }

var client = &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{DialTLSContext: dialTLS}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

var challengeField = regexp.MustCompile(`([a-zA-Z]+)=(?:"([^"]*)"|([^\s,]+))`)

// HTTP Digest нужен камерам, где для ONVIF выбран режим аутентификации digest.
func (q Request) digest(challenge, method, uri string) string {
	if !strings.HasPrefix(strings.ToLower(challenge), "digest ") {
		return ""
	}
	f := map[string]string{}
	for _, m := range challengeField.FindAllStringSubmatch(challenge[7:], -1) {
		f[strings.ToLower(m[1])] = m[2] + m[3]
	}
	hash := func(s string) string { return fmt.Sprintf("%x", md5.Sum([]byte(s))) }
	switch strings.ToUpper(f["algorithm"]) {
	case "", "MD5":
	case "SHA-256":
		hash = func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	default:
		return ""
	}
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace
	ha1, ha2 := hash(q.User+":"+f["realm"]+":"+q.Password), hash(method+":"+uri)
	out := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s"`, quote(q.User), f["realm"], f["nonce"], uri)
	if f["qop"] == "" {
		out += `, response="` + hash(ha1+":"+f["nonce"]+":"+ha2) + `"`
	} else {
		cn := fmt.Sprintf("%x", random(8))
		out += `, qop=auth, nc=00000001, cnonce="` + cn + `", response="` + hash(ha1+":"+f["nonce"]+":00000001:"+cn+":auth:"+ha2) + `"`
	}
	if f["algorithm"] != "" {
		out += ", algorithm=" + f["algorithm"]
	}
	if f["opaque"] != "" {
		out += `, opaque="` + f["opaque"] + `"`
	}
	return out
}
func (q Request) post(op, header, body string) (*http.Response, error) {
	msg := `<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:d="` + ns + `" xmlns:t="http://www.onvif.org/ver10/schema">` + header + `<s:Body><d:` + op + `>` + body + `</d:` + op + `></s:Body></s:Envelope>`
	auth := ""
	for {
		req, e := http.NewRequest("POST", q.URL, strings.NewReader(msg))
		if e != nil {
			return nil, e
		}
		req.Header.Set("Content-Type", `application/soap+xml; charset=utf-8; action="`+ns+"/"+op+`"`)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		r, e := client.Do(req)
		if errors.Is(e, errPin) {
			return nil, errPin
		}
		if e != nil {
			return nil, netError{errors.New("Камера не ответила. Проверьте питание, адрес, порт и доступность её подсети с этого компьютера.")}
		}
		if r.StatusCode != 401 || auth != "" || header == "" {
			return r, nil
		}
		for _, c := range r.Header.Values("WWW-Authenticate") {
			if auth = q.digest(c, "POST", req.URL.RequestURI()); auth != "" {
				break
			}
		}
		if auth == "" {
			return r, nil
		}
		r.Body.Close()
	}
}

// Камера отклоняет вход, если её часы расходятся с компьютером, поэтому время берётся у неё.
func (q *Request) sync() error {
	r, e := q.post("GetSystemDateAndTime", "", "")
	if e != nil {
		return e
	}
	defer r.Body.Close()
	var root Node
	if xml.NewDecoder(io.LimitReader(r.Body, 512000)).Decode(&root) != nil {
		return nil
	}
	utc := root.get("Body", "GetSystemDateAndTimeResponse", "SystemDateAndTime", "UTCDateTime")
	num := func(path ...string) int { n, _ := strconv.Atoi(utc.val(path...)); return n }
	if num("Date", "Year") > 1969 && num("Date", "Month") > 0 && num("Date", "Day") > 0 {
		t := time.Date(num("Date", "Year"), time.Month(num("Date", "Month")), num("Date", "Day"), num("Time", "Hour"), num("Time", "Minute"), num("Time", "Second"), 0, time.UTC)
		q.skew = time.Until(t)
	}
	return nil
}
func (q Request) call(op, body string) (Node, error) {
	var root Node
	nonce := random(20)
	now := time.Now().Add(q.skew).UTC().Format(time.RFC3339)
	hash := sha1.Sum(append(nonce, []byte(now+q.Password)...))
	enc := base64.StdEncoding.EncodeToString
	header := fmt.Sprintf(`<s:Header><w:Security xmlns:w="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" s:mustUnderstand="true"><w:UsernameToken><w:Username>%s</w:Username><w:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">%s</w:Password><w:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">%s</w:Nonce><u:Created>%s</u:Created></w:UsernameToken></w:Security></s:Header>`, escape(q.User), enc(hash[:]), enc(nonce), now)
	r, e := q.post(op, header, body)
	if e != nil {
		return root, e
	}
	defer r.Body.Close()
	e = xml.NewDecoder(io.LimitReader(r.Body, 512000)).Decode(&root)
	b := root.get("Body")
	fault := b.get("Fault")
	code := fault.val("Code", "Subcode", "Value") + fault.val("Code", "Subcode", "Subcode", "Value")
	reason := fault.val("Reason", "Text")
	if r.StatusCode == 401 || r.StatusCode == 403 || strings.Contains(code, "NotAuthorized") || strings.Contains(code, "FailedAuthentication") || strings.Contains(reason, "Authorized") {
		return Node{}, errAccess
	}
	result := b.get(op + "Response")
	if e != nil || r.StatusCode/100 != 2 || result.XMLName.Space != ns {
		if reason != "" {
			reason = " Ответ камеры: " + string([]rune(reason)[:min(200, len([]rune(reason)))])
		}
		return Node{}, fmt.Errorf("Камера не выполнила %s (HTTP %d).%s", op, r.StatusCode, reason)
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

// Адрес без протокола даёт два варианта, при входе они пробуются по очереди.
func addresses(raw string) ([]string, error) {
	list := []string{raw}
	if !strings.Contains(raw, "://") {
		list = []string{"https://" + raw, "http://" + raw}
	}
	for i, v := range list {
		u, e := endpoint(v)
		if e != nil {
			return nil, e
		}
		list[i] = u.String()
	}
	return list, nil
}
func validIP(s string, p int) bool {
	ip, e := netip.ParseAddr(s)
	if e != nil || !ip.Is4() || !ip.IsPrivate() || p < 1 || p > 30 {
		return false
	}
	network := netip.PrefixFrom(ip, p).Masked()
	return network.Addr() != ip && network.Contains(ip.Next())
}
func (q Request) info() (map[string]string, error) {
	n, e := q.call("GetDeviceInformation", "")
	if e != nil {
		return nil, e
	}
	return map[string]string{"URL": q.URL, "brand": n.val("Manufacturer"), "model": n.val("Model"), "serial": n.val("SerialNumber"), "firmware": n.val("FirmwareVersion")}, nil
}
func (q Request) run() (any, error) {
	if q.User == "" || q.Password == "" {
		return nil, errors.New("Введите текущие логин и пароль.")
	}
	if q.Op == "info" {
		// Адреса пробуются по очереди, пока камера не ответит. Ошибка входа прекращает перебор,
		// чтобы камера не заблокировала пользователя.
		var last error
		for _, raw := range append([]string{q.URL}, q.URLs...) {
			u, e := endpoint(raw)
			if e != nil {
				return nil, e
			}
			if last != nil && u.String() == q.URL {
				continue
			}
			q.URL = u.String()
			if e = q.sync(); e == nil {
				var data map[string]string
				if data, e = q.info(); e == nil {
					return data, nil
				}
			}
			if errors.Is(e, errAccess) || errors.Is(e, errPin) {
				return nil, e
			}
			last = e
		}
		return nil, last
	}
	u, e := endpoint(q.URL)
	if e != nil {
		return nil, e
	}
	q.URL = u.String()
	if e = q.sync(); e != nil {
		return nil, e
	}
	switch q.Op {
	case "interfaces":
		return q.adapters()
	case "account":
		return q.account(u.Scheme == "https")
	case "ip":
		return q.move(u.Hostname())
	}
	return nil, errors.New("Неизвестная операция.")
}

// Смена логина и пароля. ONVIF не умеет переименовывать пользователя, поэтому для нового логина
// создаётся второй администратор, вход под ним проверяется и только затем удаляется прежний.
func (q Request) account(secure bool) (any, error) {
	if !secure && !q.Plain {
		return nil, errors.New("Подключение без шифрования. Подтвердите отправку нового пароля по HTTP.")
	}
	login := strings.TrimSpace(q.NewUser)
	if login == "" {
		login = q.User
	}
	if len(q.New) < 8 || login == q.User && q.New == q.Password {
		return nil, errors.New("Укажите другой пароль длиной от 8 символов.")
	}
	n, e := q.call("GetUsers", "")
	if e != nil {
		return nil, e
	}
	admin := false
	for _, v := range n.all("User") {
		name := v.val("Username")
		if name == q.User && v.val("UserLevel") == "Administrator" {
			admin = true
		}
		if name == login && login != q.User {
			return nil, errors.New("Пользователь с таким логином уже есть в камере.")
		}
	}
	if !admin {
		return nil, errors.New("Нужна учётная запись администратора ONVIF.")
	}
	op, body := "SetUser", "<d:User><t:Username>"+escape(login)+"</t:Username><t:Password>"+escape(q.New)+"</t:Password><t:UserLevel>Administrator</t:UserLevel></d:User>"
	if login != q.User {
		op = "CreateUsers"
	}
	if _, e = q.call(op, body); e != nil {
		var ne netError
		if errors.As(e, &ne) {
			return nil, errors.New("Камера не подтвердила изменение. Проверьте вход и с прежними, и с новыми данными.")
		}
		return nil, e
	}
	next := q
	next.User, next.Password = login, q.New
	if _, e = next.call("GetUsers", ""); e != nil {
		return nil, fmt.Errorf("Камера приняла изменение, но вход с новыми данными не проверен. Прежний пользователь не удалён. %w", e)
	}
	message := "Пароль изменён, вход проверен."
	if login != q.User {
		message = "Создан администратор " + login + ", вход проверен."
		if q.DropOld {
			if _, e = next.call("DeleteUsers", "<d:Username>"+escape(q.User)+"</d:Username>"); e != nil {
				message += " Прежний логин " + q.User + " камера удалить не дала, он продолжает действовать со старым паролем. " + e.Error()
			} else {
				message += " Прежний логин " + q.User + " удалён."
			}
		} else {
			message += " Прежний логин " + q.User + " продолжает действовать."
		}
	}
	return map[string]string{"user": login, "message": message}, nil
}

var occupied = func(ip string) bool {
	c, e := net.DialTimeout("tcp4", net.JoinHostPort(ip, "80"), 1500*time.Millisecond)
	if e == nil {
		c.Close()
		return true
	}
	var no syscall.Errno
	// Отказ в соединении тоже означает, что узел существует. 10061 — код Windows.
	return errors.As(e, &no) && (no == syscall.ECONNREFUSED || no == 10061)
}
var pollPause = 2 * time.Second

func (q Request) move(host string) (any, error) {
	if !validIP(q.Address, q.Prefix) || q.Address == host {
		return nil, errors.New("Нужен новый частный IPv4 узла и префикс от 1 до 30.")
	}
	before, e := q.info()
	if e != nil {
		return nil, e
	}
	a, e := q.adapters()
	if e != nil {
		return nil, e
	}
	if len(a) != 1 || a[0].Token != q.Token || a[0].Address != q.Old {
		return nil, errors.New("Обновите сведения о сетевом интерфейсе.")
	}
	nets := networks()
	for _, n := range nets {
		if n.IP == q.Address {
			return nil, errors.New("Этот адрес занят вашим компьютером.")
		}
	}
	visible := local(netip.MustParseAddr(q.Address), nets)
	if visible && occupied(q.Address) {
		return nil, errors.New("Адрес уже занят другим устройством. Выберите свободный.")
	}
	n, e := q.call("SetNetworkInterfaces", fmt.Sprintf(`<d:InterfaceToken>%s</d:InterfaceToken><d:NetworkInterface><t:Enabled>true</t:Enabled><t:IPv4><t:Enabled>true</t:Enabled><t:Manual><t:Address>%s</t:Address><t:PrefixLength>%d</t:PrefixLength></t:Manual><t:DHCP>false</t:DHCP></t:IPv4></d:NetworkInterface>`, escape(q.Token), q.Address, q.Prefix))
	var ne netError
	lost := errors.As(e, &ne) // камера часто меняет адрес раньше, чем успевает ответить
	if e != nil && !lost {
		return nil, e
	}
	wait := 20 * time.Second
	if v := n.val("RebootNeeded"); v == "true" || v == "1" {
		if _, e = q.call("SystemReboot", ""); e != nil && !errors.As(e, &ne) {
			return nil, errors.New("Камера приняла адрес, но не перезагрузилась. Отключите и включите её питание, затем запустите поиск.")
		}
		wait = 2 * time.Minute
	}
	next := q
	next.URL = strings.Replace(q.URL, host, q.Address, 1)
	forget(host)
	forget(q.Address)
	if !visible {
		if lost {
			return nil, errors.New("Камера не подтвердила смену адреса. Новый адрес в другой подсети. Откройте к ней доступ в разделе «Подсети» и запустите поиск.")
		}
		return map[string]string{"URL": next.URL, "message": "Камера приняла адрес " + q.Address + ". Он в другой подсети, поэтому проверить его с этого компьютера нельзя. Откройте доступ в разделе «Подсети»."}, nil
	}
	for until := time.Now().Add(wait); time.Now().Before(until); time.Sleep(pollPause) {
		if after, e := next.info(); e == nil {
			if after["serial"] != before["serial"] {
				return nil, errors.New("По новому адресу отвечает другая камера. Запустите поиск и проверьте адреса.")
			}
			return map[string]string{"URL": next.URL, "message": "Адрес изменён. Камера отвечает по " + q.Address + "."}, nil
		}
	}
	return nil, errors.New("Команда отправлена, но камера пока не отвечает по адресу " + q.Address + ". Подождите минуту и запустите поиск.")
}
