package main

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Временные адреса компьютера для работы с камерами из чужой подсети.
func parseAccess(index string, list []string) (int, []netip.Prefix, error) {
	n, e := strconv.Atoi(index)
	if e != nil || n < 1 {
		return 0, nil, errors.New("Выберите сетевое подключение.")
	}
	var out []netip.Prefix
	for _, raw := range list {
		p, e := netip.ParsePrefix(raw)
		if e != nil || p.Bits() < 16 || !validIP(p.Addr().String(), p.Bits()) && !p.Addr().IsLinkLocalUnicast() {
			return 0, nil, errors.New("Адрес " + strings.TrimSpace(raw) + " не подходит. Пример: 192.168.1.249/24.")
		}
		out = append(out, p)
	}
	if len(out) == 0 || len(out) > 16 {
		return 0, nil, errors.New("Укажите от 1 до 16 адресов.")
	}
	return n, out, nil
}
