//go:build linux

package probe

import "testing"

func TestParseDefaultInterface(t *testing.T) {
	// Строки повторяют /proc/net/route: default с метрикой 100 и 2000,
	// плюс локальная сеть, которая default не является.
	table := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"tun0\t00000000\t020012C0\t0003\t0\t0\t2000\t00000000\t0\t0\t0\n" +
		"enp46s0\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
		"enp46s0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"

	if got := parseDefaultInterface([]byte(table)); got != "enp46s0" {
		t.Fatalf("parseDefaultInterface = %q, want enp46s0", got)
	}
}

func TestParseDefaultInterfaceWithoutDefault(t *testing.T) {
	table := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"enp46s0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"

	if got := parseDefaultInterface([]byte(table)); got != "" {
		t.Fatalf("parseDefaultInterface = %q, want empty", got)
	}
}
