package main

import (
	_ "embed"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var page string

func discover() ([]string, error) {
	addresses, e := net.InterfaceAddrs()
	if e != nil {
		return nil, e
	}
	var wg sync.WaitGroup
	var lock sync.Mutex
	seen := map[string]bool{}
	out := []string{}
	for _, addr := range addresses {
		local, ok := addr.(*net.IPNet)
		if !ok || local.IP.To4() == nil || local.IP.IsLoopback() {
			continue
		}
		c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: local.IP})
		if e != nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer c.Close()
			bID := random(16)
			bID[6] = bID[6]&15 | 64
			bID[8] = bID[8]&63 | 128
			id := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", bID[:4], bID[4:6], bID[6:8], bID[8:10], bID[10:])
			msg := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:n="http://www.onvif.org/ver10/network/wsdl"><s:Header><a:MessageID>` + id + `</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header><s:Body><d:Probe><d:Types>n:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>`
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, e := c.WriteToUDP([]byte(msg), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}); e != nil {
				return
			}
			b := make([]byte, 65535)
			for {
				n, from, e := c.ReadFromUDP(b)
				if e != nil {
					return
				}
				var data Node
				if xml.Unmarshal(b[:n], &data) != nil || data.val("Header", "RelatesTo") != id {
					continue
				}
				for _, m := range data.get("Body", "ProbeMatches").all("ProbeMatch") {
					for _, s := range strings.Fields(m.val("XAddrs")) {
						u, e := endpoint(s)
						if e != nil || u.Hostname() != from.IP.String() {
							continue
						}
						lock.Lock()
						if !seen[u.String()] {
							seen[u.String()] = true
							out = append(out, u.String())
						}
						lock.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()
	return out, nil
}
func main() {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	host := l.Addr().String()
	origin := "http://" + host
	key := fmt.Sprintf("%x", random(32))
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if r.Host != host {
			http.Error(w, "Host", 403)
			return
		}
		if r.URL.Path == "/" && r.Method == "GET" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, page)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("X-Key") != key {
			http.Error(w, "Forbidden", 403)
			return
		}
		if r.URL.Path == "/exit" {
			fmt.Fprint(w, "{}")
			go func() { time.Sleep(time.Second); l.Close() }()
			return
		}
		var q Request
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&q) != nil {
			http.Error(w, "JSON", 400)
			return
		}
		var result any
		var err error
		if q.Op == "add" {
			var u *url.URL
			u, err = endpoint(q.URL)
			if err == nil {
				result = u.String()
			}
		} else {
			result, err = q.run()
		}
		if err != nil {
			result = map[string]string{"error": err.Error()}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
	link := origin + "/#" + key
	fmt.Println("CamDesk | Open in browser:", link, "\nCtrl+C to exit")
	exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link).Start()
	srv := http.Server{Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	if e = srv.Serve(l); e != nil && !errors.Is(e, net.ErrClosed) {
		fmt.Println(e)
	}
}
