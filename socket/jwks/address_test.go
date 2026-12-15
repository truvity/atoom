package jwks

import (
	"net/netip"
	"testing"
)

func TestTheAddressesARefusedAtDial(t *testing.T) {
	for _, r := range []struct {
		ip      string
		private bool // refused unless the issuer allows private addresses
		always  bool // refused even then
	}{
		{ip: "127.0.0.1", private: true},
		{ip: "::1", private: true},
		{ip: "10.1.2.3", private: true},
		{ip: "172.16.0.1", private: true},
		{ip: "192.168.1.1", private: true},
		{ip: "fd00::1", private: true},
		{ip: "100.64.0.1", private: true}, // CGNAT
		{ip: "100.127.255.254", private: true},
		{ip: "198.18.0.1", private: true},
		{ip: "::ffff:10.0.0.1", private: true}, // IPv4-mapped
		{ip: "169.254.169.254", always: true},  // link-local: the metadata address
		{ip: "fe80::1", always: true},
		{ip: "224.0.0.1", always: true},
		{ip: "ff02::1", always: true},
		{ip: "0.0.0.0", always: true},
		{ip: "::", always: true},
		{ip: "0.1.2.3", always: true},
		{ip: "255.255.255.255", always: true},
		{ip: "64:ff9b::a00:1", always: true}, // NAT64 of 10.0.0.1
		{ip: "2002:a00:1::", always: true},   // 6to4 of 10.0.0.1
		{ip: "8.8.8.8"},
		{ip: "100.63.255.255"}, // just under CGNAT
		{ip: "100.128.0.1"},    // just over
		{ip: "2606:4700::1111"},
	} {
		ip := netip.MustParseAddr(r.ip)
		if got, want := blockedAddress(ip, false), r.private || r.always; got != want {
			t.Errorf("%s: refused %v; want %v", r.ip, got, want)
		}
		if got := blockedAddress(ip, true); got != r.always {
			t.Errorf("%s with the allowance: refused %v; want %v", r.ip, got, r.always)
		}
	}
}
