package main

import (
	"net/netip"
	"testing"
)

func TestSubnetPlan(t *testing.T) {
	q := igmpQuery(netip.MustParseAddr("192.168.0.5"))
	if checksum(q[:24]) != 0 || checksum(q[24:]) != 0 {
		t.Fatal("checksum")
	}
	if ip, ok := neighbor(q); !ok || ip.String() != "192.168.0.5" {
		t.Fatal(ip, ok)
	}
	udp := make([]byte, 28)
	copy(udp, []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 1, 17, 0, 0, 192, 168, 1, 64, 239, 255, 255, 250, 0, 80, 0x90, 0x9c})
	if ip, ok := neighbor(udp); !ok || ip.String() != "192.168.1.64" {
		t.Fatal(ip, ok)
	}
	udp[16] = 10 // не multicast: отправитель может быть за маршрутизатором
	if _, ok := neighbor(udp); ok {
		t.Fatal("unicast")
	}
	for _, b := range [][]byte{nil, {0x4f}, q[:22]} {
		if _, ok := neighbor(b); ok {
			t.Fatal("short packet")
		}
	}
	seen := map[netip.Addr]bool{}
	for _, s := range []string{"192.168.0.7", "192.168.1.64", "192.168.1.249", "10.5.5.5"} {
		seen[netip.MustParseAddr(s)] = true
	}
	p := plan(seen, []Network{{Subnet: "192.168.0.0/24"}})
	if len(p) != 2 || p[0][0].String() != "192.168.1.248/24" || p[1][0].String() != "10.5.5.249/24" {
		t.Fatal(p)
	}
}
func TestBrand(t *testing.T) {
	for _, c := range [][4]string{
		{"HIKVISION DS-2CD2143", "", "", "Hikvision"}, {"IPC", "DH-IPC-HDW2431", "", "Dahua"}, {"UNV", "IPC322", "", "Uniview"},
		{"", "", "44:19:b6:01:02:03", "Hikvision"}, {"Camera", "X1", "", ""}, {"universal", "", "", ""},
	} {
		if b := brandOf(c[0], c[1], c[2]); b != c[3] {
			t.Fatal(c, b)
		}
	}
}
func TestSearchJoinsSubnets(t *testing.T) {
	oldNets, oldReveal, oldNeighbors := networks, reveal, neighbors
	defer func() { networks, reveal, neighbors = oldNets, oldReveal, oldNeighbors; joined = map[string]bool{} }()
	list := []Network{{"a", "192.0.2.1", "192.0.2.0/24", 999}}
	networks = func() []Network { return list }
	reveal = func() (func() error, error) {
		return func() error { list = append(list, Network{"a", "192.168.1.249", "192.168.1.0/24", 999}); return nil }, nil
	}
	neighbors = func() map[string]string {
		return map[string]string{"192.168.1.64": "44:19:b6:01:02:03", "192.168.1.70": "02:00:00:00:00:09", "10.9.9.9": "44:19:b6:01:02:04"}
	}
	r, e := search()
	if e != nil || len(r.Devices) != 1 || r.Devices[0].Brand != "Hikvision" || !r.Devices[0].Other || r.Devices[0].Foreign || len(r.Joined) != 1 {
		t.Fatal(r, e)
	}
}
