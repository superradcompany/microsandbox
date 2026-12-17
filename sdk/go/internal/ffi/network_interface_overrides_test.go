package ffi

import (
	"encoding/json"
	"testing"
)

func TestRequiresNetworkInterfaceOverrides(t *testing.T) {
	if requiresNetworkInterfaceOverrides(nil) {
		t.Fatal("nil network must not require the marker")
	}
	if requiresNetworkInterfaceOverrides(&NetworkOptions{}) {
		t.Fatal("nil interface must not require the marker")
	}
	if requiresNetworkInterfaceOverrides(&NetworkOptions{Interface: &InterfaceOverridesOptions{}}) {
		t.Fatal("empty interface must not require the marker")
	}
	str := func(s string) *string { return &s }
	mtu := uint16(9000)
	for name, iface := range map[string]*InterfaceOverridesOptions{
		"mac":          {MAC: str("02:4d:53:42:00:01")},
		"mtu":          {MTU: &mtu},
		"ipv4_address": {IPv4Address: str("172.16.0.5")},
		"ipv6_address": {IPv6Address: str("fd42:6d73:62::5")},
		"ipv4_pool":    {IPv4Pool: str("10.0.0.0/16")},
		"ipv6_pool":    {IPv6Pool: str("fd42::/48")},
	} {
		if !requiresNetworkInterfaceOverrides(&NetworkOptions{Interface: iface}) {
			t.Fatalf("nested %s must require the marker", name)
		}
	}
	if requiresNetworkInterfaceOverrides(&NetworkOptions{IPv4Pool: "10.0.0.0/16"}) {
		t.Fatal("flat pool alone must not require the marker")
	}
}

func TestInterfaceOverridesOptionsJSON(t *testing.T) {
	str := func(s string) *string { return &s }
	mtu := uint16(9000)
	raw, err := json.Marshal(NetworkOptions{Interface: &InterfaceOverridesOptions{
		MAC: str("02:4d:53:42:00:01"), MTU: &mtu,
		IPv4Address: str("172.16.0.5"), IPv6Address: str("fd42:6d73:62::5"),
		IPv4Pool: str("10.0.0.0/16"), IPv6Pool: str("fd42::/48"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	iface, ok := got["interface"].(map[string]any)
	if !ok {
		t.Fatalf("interface missing from %s", raw)
	}
	for _, key := range []string{"mac", "mtu", "ipv4_address", "ipv6_address", "ipv4_pool", "ipv6_pool"} {
		if _, ok := iface[key]; !ok {
			t.Fatalf("interface key %q missing from %s", key, raw)
		}
	}
	empty, err := json.Marshal(NetworkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var emptyGot map[string]any
	if err := json.Unmarshal(empty, &emptyGot); err != nil {
		t.Fatal(err)
	}
	if _, present := emptyGot["interface"]; present {
		t.Fatal("empty network options must omit interface")
	}
}
