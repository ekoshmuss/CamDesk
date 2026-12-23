package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestSixWSResponders(t *testing.T) {
	all := wsInventory{}
	for batch := 0; batch < 2; batch++ {
		stats := newPacketStats()
		for i := 0; i < 12; i++ {
			source := fmt.Sprintf("192.168.21.%d", 9+i%6)
			msg := []byte(`<Envelope><Header><RelatesTo>test</RelatesTo></Header><Body><ProbeMatches><ProbeMatch><Types>wsdp:Device pub:Computer</Types><XAddrs>http://192.168.1.11/private</XAddrs></ProbeMatch></ProbeMatches></Body></Envelope>`)
			list, why := parseWithReport(msg, "test", "other", source, stats)
			if len(list) > 0 || why != "WS · нет признаков ONVIF" {
				t.Fatal(list, why)
			}
			parseWithReport(msg, "wrong", "also-wrong", source, stats)
		}
		all.merge(stats.unconfirmed)
	}
	rows := all.rows()
	if len(rows) != 6 || rows[0].IP != "192.168.21.9" {
		t.Fatal(rows)
	}
	for _, row := range rows {
		if row.Packets != 4 || strings.Join(row.Types, ",") != "pub:Computer,wsdp:Device" {
			t.Fatal(row)
		}
	}
}
func TestWSDeviceWithoutTypes(t *testing.T) {
	stats := newPacketStats()
	parseWithReport([]byte(`<Envelope><Body><ProbeMatches><ProbeMatch/></ProbeMatches></Body></Envelope>`), "test", "", "10.0.0.2", stats)
	rows := stats.unconfirmed.rows()
	if len(rows) != 1 || len(rows[0].Types) != 0 {
		t.Fatal(rows)
	}
}
