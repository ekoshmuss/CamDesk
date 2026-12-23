package main

import (
	"encoding/binary"
	"net/netip"
	"sort"
)

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	s = s>>16 + s&0xffff
	return ^uint16(s>>16 + s)
}

// Общий запрос IGMPv3 с IP-заголовком. На него отвечает каждое устройство сегмента, которое
// слушает multicast, а камеры с ONVIF слушают его всегда. Подсеть устройства не важна.
func igmpQuery(source netip.Addr) []byte {
	b := make([]byte, 36)
	copy(b, []byte{0x46, 0xc0, 0, 36, 0, 0, 0, 0, 1, 2})
	from, to := source.As4(), [4]byte{224, 0, 0, 1}
	copy(b[12:], from[:])
	copy(b[16:], to[:])
	copy(b[20:], []byte{0x94, 4, 0, 0}) // Router Alert
	binary.BigEndian.PutUint16(b[10:], checksum(b[:24]))
	copy(b[24:], []byte{0x11, 10, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0})
	binary.BigEndian.PutUint16(b[26:], checksum(b[24:]))
	return b
}

// Адрес отправителя пакета, если пакет доказывает, что отправитель в этом же сегменте:
// IGMP не проходит через маршрутизатор, как и протоколы обнаружения.
func neighbor(packet []byte) (netip.Addr, bool) {
	if len(packet) < 20 || packet[0]>>4 != 4 {
		return netip.Addr{}, false
	}
	size := int(packet[0]&15) * 4
	if size < 20 || len(packet) < size+4 {
		return netip.Addr{}, false
	}
	switch packet[9] {
	case 2:
	case 17:
		if to := packet[16]; to < 224 {
			return netip.Addr{}, false
		}
		switch binary.BigEndian.Uint16(packet[size+2:]) {
		case 1900, 3702, 5353, 37020, 37810:
		default:
			return netip.Addr{}, false
		}
	default:
		return netip.Addr{}, false
	}
	ip := netip.AddrFrom4([4]byte(packet[12:16]))
	return ip, ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

const maxSubnets = 16

// Варианты адреса компьютера для каждой чужой подсети, где замечены устройства.
func plan(seen map[netip.Addr]bool, nets []Network) [][]netip.Prefix {
	groups := map[netip.Prefix]int{}
	for ip := range seen {
		if !local(ip, nets) {
			groups[netip.PrefixFrom(ip, 24).Masked()]++
		}
	}
	list := make([]netip.Prefix, 0, len(groups))
	for p := range groups {
		list = append(list, p)
	}
	// Если подсетей слишком много, важнее те, где больше устройств.
	sort.Slice(list, func(i, j int) bool {
		if groups[list[i]] != groups[list[j]] {
			return groups[list[i]] > groups[list[j]]
		}
		return list[i].Addr().Less(list[j].Addr())
	})
	var out [][]netip.Prefix
	for _, p := range list[:min(len(list), maxSubnets)] {
		b := p.Addr().As4()
		var options []netip.Prefix
		for last := byte(249); last > 200 && len(options) < 4; last-- {
			b[3] = last
			if ip := netip.AddrFrom4(b); !seen[ip] {
				options = append(options, netip.PrefixFrom(ip, 24))
			}
		}
		out = append(out, options)
	}
	return out
}
