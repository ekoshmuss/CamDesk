package main

import (
	"net/netip"
	"sort"
	"strings"
)

// Diagnostic data from the local discovery exchange. Never use a WS
// announcement as a login target or expose the advertised URLs.
type WSResponse struct {
	IP      string
	Types   []string
	Packets int
}
type wsInventory map[string]WSResponse

func (w wsInventory) add(ip string, types []string, count int) {
	row, exists := w[ip]
	if !exists && len(w) >= 1024 {
		return
	}
	row.IP = ip
	row.Packets += count
	for _, name := range types {
		if len(row.Types) >= 6 {
			break
		}
		if len(name) > 64 || name == "" || strings.IndexFunc(name, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_.:-", r))
		}) >= 0 {
			continue
		}
		if !hasType(row.Types, name) {
			row.Types = append(row.Types, name)
		}
	}
	w[ip] = row
}
func hasType(list []string, t string) bool {
	for _, s := range list {
		if s == t {
			return true
		}
	}
	return false
}
func (w wsInventory) observe(source string, matches []Node) {
	a, e := netip.ParseAddr(source)
	if e != nil || !a.Is4() || a.IsLoopback() || !(a.IsGlobalUnicast() || a.IsLinkLocalUnicast()) {
		return
	}
	var types []string
	for _, m := range matches {
		types = append(types, strings.Fields(m.val("Types"))...)
	}
	w.add(a.String(), types, 1)
}
func (w wsInventory) merge(batch wsInventory) {
	for _, row := range batch {
		w.add(row.IP, row.Types, row.Packets)
	}
}
func (w wsInventory) rows() []WSResponse {
	out := make([]WSResponse, 0, len(w))
	for _, row := range w {
		sort.Strings(row.Types)
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return netip.MustParseAddr(out[i].IP).Less(netip.MustParseAddr(out[j].IP)) })
	return out
}
