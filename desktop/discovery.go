package main

import (
	"encoding/xml"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

type Network struct{ Name, IP, Subnet string }
type Camera struct{ URL, Name, Hardware string }
type Result struct {
	Devices      []Camera
	Sent, Failed int
}

func networks() []Network {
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
			list = append(list, Network{nic.Name, ip.IP.String(), ip.IP.Mask(ip.Mask).String() + "/" + strings.Split(ip.String(), "/")[1]})
		}
	}
	return list
}

func parseReply(data []byte, id, source string) []Camera {
	var body Node
	if xml.Unmarshal(data, &body) != nil || body.val("Header", "RelatesTo") != id {
		return nil
	}
	var found []Camera
	for _, m := range body.get("Body", "ProbeMatches").all("ProbeMatch") {
		var dev Camera
		for _, raw := range strings.Fields(m.val("Scopes")) {
			u, e := url.Parse(raw)
			if e != nil || u.Scheme != "onvif" {
				continue
			}
			key, val, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
			if !ok || len(val) > 160 {
				continue
			}
			switch key {
			case "name":
				dev.Name = val
			case "hardware":
				dev.Hardware = val
			}
		}
		for _, raw := range strings.Fields(m.val("XAddrs")) {
			u, e := endpoint(raw)
			if e != nil || u.Hostname() != source {
				continue
			}
			dev.URL = u.String()
			found = append(found, dev)
		}
	}
	return found
}

var selectInterface = func(c *net.UDPConn, ip net.IP) error { return nil }

func probe(n Network, emit func(Camera)) bool {
	ip := net.ParseIP(n.IP).To4()
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if e != nil {
		return false
	}
	defer c.Close()
	if selectInterface(c, ip) != nil {
		return false
	}
	bID := random(16)
	bID[6] = bID[6]&15 | 64
	bID[8] = bID[8]&63 | 128
	id := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", bID[:4], bID[4:6], bID[6:8], bID[8:10], bID[10:])
	msg := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:n="http://www.onvif.org/ver10/network/wsdl"><s:Header><a:MessageID>` + id + `</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header><s:Body><d:Probe><d:Types>n:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>`
	c.SetDeadline(time.Now().Add(4 * time.Second))
	group := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}
	if _, e = c.WriteToUDP([]byte(msg), group); e != nil {
		return false
	}
	retry := time.AfterFunc(650*time.Millisecond, func() { c.WriteToUDP([]byte(msg), group) })
	defer retry.Stop()
	buf := make([]byte, 65535)
	for {
		n, peer, e := c.ReadFromUDP(buf)
		if e != nil {
			ne, ok := e.(net.Error)
			return ok && ne.Timeout()
		}
		for _, dev := range parseReply(buf[:n], id, peer.IP.String()) {
			emit(dev)
		}
	}
}
func search() Result {
	result := Result{Devices: []Camera{}}
	seen := map[string]Camera{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, nic := range networks() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sent := probe(nic, func(dev Camera) { mu.Lock(); seen[dev.URL] = dev; mu.Unlock() })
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
	for _, dev := range seen {
		result.Devices = append(result.Devices, dev)
	}
	sort.Slice(result.Devices, func(i, j int) bool { return result.Devices[i].URL < result.Devices[j].URL })
	return result
}
