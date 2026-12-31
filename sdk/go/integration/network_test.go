//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestNetworkPolicyProfiles verifies composed public + private profiles accept
// public + private/LAN egress and blocks loopback/link-local/metadata.
// We can only assert on a public reach here (LAN is environment-specific).
func TestNetworkPolicyProfiles(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-nonlocal-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(microsandbox.NetworkPolicy.FromProfiles(
			microsandbox.NetworkProfilePublic,
			microsandbox.NetworkProfilePrivate,
		)),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// TCP reach check (wget) rather than ICMP (ping) — many CI runners
	// strip CAP_NET_RAW or block ICMP egress, which would falsely fail
	// what is fundamentally an egress-policy test.
	out, err := sb.Shell(ctx, "wget -q -O - --timeout=10 http://1.1.1.1/",
		microsandbox.WithExecTimeout(20*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !out.Success() {
		t.Errorf("expected composed profiles to permit public TCP; stdout=%q stderr=%q",
			out.Stdout(), out.Stderr())
	}
}

// TestCustomPolicyDefaultEgressDeny verifies that DefaultEgress=Deny with no
// matching rule blocks outbound traffic.
func TestCustomPolicyDefaultEgressDeny(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-defegress-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			DefaultEgress:  microsandbox.PolicyActionDeny,
			DefaultIngress: microsandbox.PolicyActionAllow,
			// No matching egress rule: outbound to 1.1.1.1 should be blocked.
			Rules: []microsandbox.PolicyRule{
				{
					Action:      microsandbox.PolicyActionAllow,
					Direction:   microsandbox.PolicyDirectionEgress,
					Destination: "127.0.0.1/32",
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// Use TCP (wget) instead of ICMP (ping -W 3): default-deny rejects TCP
	// immediately rather than stalling 3 seconds waiting for an ICMP reply.
	out, err := sb.Shell(ctx, "wget -q -O - --timeout=2 http://1.1.1.1/",
		microsandbox.WithExecTimeout(10*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if out.Success() {
		t.Errorf("expected default-deny egress to block 1.1.1.1; stdout=%q stderr=%q",
			out.Stdout(), out.Stderr())
	}
}

// TestCustomPolicyAllowSpecificEgress verifies that an explicit allow rule
// for a destination + port combination opens just that path while leaving
// other destinations blocked.
func TestCustomPolicyAllowSpecificEgress(t *testing.T) {
	ctx := integrationCtx(t)
	name := uniqueIntegrationName(t, "go-net-ip")

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			DefaultEgress: microsandbox.PolicyActionDeny,
			Rules: []microsandbox.PolicyRule{
				{
					Action:      microsandbox.PolicyActionAllow,
					Direction:   microsandbox.PolicyDirectionEgress,
					Destination: "1.1.1.1",
					Protocol:    microsandbox.PolicyProtocolTCP,
					Port:        "443",
				},
				{
					Action:      microsandbox.PolicyActionAllow,
					Direction:   microsandbox.PolicyDirectionEgress,
					Destination: "link-local",
					Protocol:    microsandbox.PolicyProtocolTCP,
					Port:        "80",
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	h, err := microsandbox.GetSandbox(ctx, name)
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	if !strings.Contains(liveConfigJSON(t, ctx, h), `"link_local"`) {
		t.Errorf("expected link-local rule in ConfigJSON; got %s", liveConfigJSON(t, ctx, h))
	}

	// 1.1.1.1:443 should be reachable; 8.8.8.8:443 should not.
	out, err := sb.Shell(ctx,
		"nc -zv -w 5 1.1.1.1 443 2>&1 || echo cloudflare-failed; "+
			"nc -zv -w 5 8.8.8.8 443 2>&1 || echo google-failed",
		microsandbox.WithExecTimeout(20*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	combined := out.Stdout() + out.Stderr()
	if strings.Contains(combined, "cloudflare-failed") {
		t.Errorf("expected 1.1.1.1:443 to be allowed; got %q", combined)
	}
	if !strings.Contains(combined, "google-failed") {
		t.Errorf("expected 8.8.8.8:443 to be blocked; got %q", combined)
	}
}

// TestCustomPolicyPortRange verifies that a port-range rule serialises as
// "443-443" and the runtime evaluates it correctly. We test by allowing
// only a narrow range and confirming that an in-range port survives while
// an out-of-range port is blocked.
func TestCustomPolicyPortRange(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-portrange-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			DefaultEgress: microsandbox.PolicyActionDeny,
			// This test checks TCP rejection rather than an HTTP denial response.
			HTTP: &microsandbox.HTTPConfig{DenyResponse: false},
			Rules: []microsandbox.PolicyRule{
				{
					Action:    microsandbox.PolicyActionAllow,
					Direction: microsandbox.PolicyDirectionEgress,
					// Match any destination on TCP within the port range.
					Destination: "*",
					Protocols:   []microsandbox.PolicyProtocol{microsandbox.PolicyProtocolTCP},
					Ports:       []string{"443-443"},
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// A denied port must still fail to connect unless HTTP responses are enabled.
	out, err := sb.Shell(ctx,
		"nc -zv -w 5 1.1.1.1 443 2>&1 || echo p443-failed; "+
			"nc -zv -w 5 1.1.1.1 80 2>&1 || echo p80-failed",
		microsandbox.WithExecTimeout(20*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	combined := out.Stdout() + out.Stderr()
	if strings.Contains(combined, "p443-failed") {
		t.Errorf("expected port 443 to be allowed; got %q", combined)
	}
	if !strings.Contains(combined, "p80-failed") {
		t.Errorf("expected port 80 to be blocked; got %q", combined)
	}

}

// TestCustomPolicyMultiProtocol exercises the Vec<Protocol> wire shape via
// the Protocols slice. Smoke-only: we just confirm creation accepts the
// config and the resulting sandbox is reachable.
func TestCustomPolicyMultiProtocolCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-multiproto-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			DefaultEgress: microsandbox.PolicyActionAllow,
			Rules: []microsandbox.PolicyRule{
				{
					Action:      microsandbox.PolicyActionDeny,
					Direction:   microsandbox.PolicyDirectionEgress,
					Destination: "192.0.2.0/24",
					Protocols: []microsandbox.PolicyProtocol{
						microsandbox.PolicyProtocolTCP,
						microsandbox.PolicyProtocolUDP,
					},
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with multi-protocol rule: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
}

// TestCustomPolicyDirectionAny verifies the Direction.Any value (rule
// applies to both egress and ingress) round-trips through the wire format.
func TestCustomPolicyDirectionAnyCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-dirany-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			DefaultEgress:  microsandbox.PolicyActionDeny,
			DefaultIngress: microsandbox.PolicyActionDeny,
			Rules: []microsandbox.PolicyRule{
				{
					Action:      microsandbox.PolicyActionAllow,
					Direction:   microsandbox.PolicyDirectionAny,
					Destination: "127.0.0.1/32",
				},
			},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
}

// TestDNSConfigCreates verifies that the DNS sub-config (rebind protection,
// nameservers, query timeout) is accepted by the FFI without error. We
// don't validate runtime DNS behaviour because that depends on the test
// environment's network.
func TestDNSConfigCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-dnscfg-" + t.Name()

	rebind := true
	timeoutMs := uint64(5000)
	network := microsandbox.NetworkPolicy.AllowAll()
	network.DNS = &microsandbox.DNSConfig{
		RebindProtection: &rebind,
		Nameservers:      []string{"1.1.1.1:53"},
		QueryTimeoutMs:   &timeoutMs,
	}
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "true")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !out.Success() {
		t.Errorf("expected sandbox with DNS config to boot and run a noop")
	}
}

// TestNetworkSecretViolationActionCreates verifies that the network-wide
// secret_violation_action field is accepted. Triggering an actual violation
// requires a TLS-intercepting outbound, which is brittle in CI.
func TestNetworkSecretViolationActionCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-onviolation-" + t.Name()
	network := microsandbox.NetworkPolicy.FromProfiles(microsandbox.NetworkProfilePublic)
	network.SecretViolationAction = microsandbox.ViolationActionBlockAndLog

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
}

// TestSecretWithViolationAction exercises the per-secret override.
func TestSecretWithViolationAction(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-secretviol-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithSecrets(microsandbox.Secret.Env(
			"VIOLATION_KEY",
			"value-not-leaked-xyz",
			microsandbox.SecretEnvOptions{
				Allow:           []string{"api.example.com"},
				ViolationAction: microsandbox.ViolationActionBlock,
			},
		)),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "printenv VIOLATION_KEY; true")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if strings.Contains(out.Stdout(), "value-not-leaked-xyz") {
		t.Error("secret value leaked into env")
	}
}

// TestTLSConfigUpstreamCACertsCreates ensures the TLSConfig.UpstreamCACerts
// field accepts a list of paths and the create call doesn't error.
// The paths can be empty/absent here — we're testing wiring, not TLS.
func TestTLSConfigUpstreamCACertsCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-upstreamcas-" + t.Name()
	network := microsandbox.NetworkPolicy.AllowAll()
	network.TLS = &microsandbox.TLSConfig{UpstreamCACerts: []string{}}

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
}

// TestNetworkMaxTCPConnectionsCreates exercises the connection-cap option.
func TestNetworkMaxTCPConnectionsCreates(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-maxconn-" + t.Name()

	max := uint(64)
	network := microsandbox.NetworkPolicy.AllowAll()
	network.MaxTCPConnections = &max
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
}

type inspectedInterface struct {
	MAC         []uint8 `json:"mac"`
	MTU         *uint16 `json:"mtu"`
	IPv4Address *string `json:"ipv4_address"`
	IPv6Address *string `json:"ipv6_address"`
	IPv4Pool    *string `json:"ipv4_pool"`
	IPv6Pool    *string `json:"ipv6_pool"`
}

func inspectPersistedInterface(t *testing.T, ctx context.Context, sb *microsandbox.Sandbox) inspectedInterface {
	t.Helper()
	cfg, err := sb.Config(ctx)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	raw, err := json.Marshal(cfg.Spec.Network)
	if err != nil {
		t.Fatalf("marshal network: %v", err)
	}
	var persisted struct {
		Interface inspectedInterface `json:"interface"`
	}
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("decode network: %v", err)
	}
	return persisted.Interface
}

func hostHasIPv6Route() bool {
	conn, err := net.Dial("udp6", "[2001:db8::1]:443")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func guestAddressExpectations(t *testing.T, ipv4Prefix, ipv6Prefix string) []string {
	t.Helper()
	wants := []string{ipv4Prefix}
	if hostHasIPv6Route() {
		return append(wants, ipv6Prefix)
	}
	t.Log("host has no IPv6 route; skipping guest IPv6 address assertion")
	return wants
}

func TestNetworkInterfaceOverridesApplyToGuest(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-iface-" + t.Name()
	mac, mtu := "02:4d:53:42:00:01", uint16(9000)
	ipv4, ipv6 := "10.88.0.2", "fd42:6d73:62::2"
	v4pool, v6pool := "10.88.0.0/16", "fd42:6d73:62::/48"
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{Interface: &microsandbox.InterfaceOverrides{
			MAC: &mac, MTU: &mtu, IPv4Address: &ipv4, IPv6Address: &ipv6,
			IPv4Pool: &v4pool, IPv6Pool: &v6pool,
		}}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	persisted := inspectPersistedInterface(t, ctx, sb)
	if !slices.Equal(persisted.MAC, []byte{0x02, 0x4d, 0x53, 0x42, 0x00, 0x01}) ||
		persisted.MTU == nil || *persisted.MTU != 9000 ||
		persisted.IPv4Address == nil || *persisted.IPv4Address != ipv4 ||
		persisted.IPv6Address == nil || *persisted.IPv6Address != ipv6 ||
		persisted.IPv4Pool == nil || *persisted.IPv4Pool != v4pool ||
		persisted.IPv6Pool == nil || *persisted.IPv6Pool != v6pool {
		t.Fatalf("persisted interface = %+v", persisted)
	}

	out, err := sb.Shell(ctx, "cat /sys/class/net/eth0/address; cat /sys/class/net/eth0/mtu; ip -o addr show dev eth0")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	stdout := out.Stdout()
	for _, want := range []string{mac, "9000", ipv4 + "/", ipv6 + "/"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("guest interface missing %q in %q", want, stdout)
		}
	}
}

func TestNetworkInterfaceIdentityWithFlatPools(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-iface-flat-" + t.Name()
	mac, mtu := "02:4d:53:42:00:02", uint16(1400)
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			Interface: &microsandbox.InterfaceOverrides{MAC: &mac, MTU: &mtu},
			IPv4Pool:  "10.90.0.0/16",
			IPv6Pool:  "fd42:6d73:99::/48",
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	persisted := inspectPersistedInterface(t, ctx, sb)
	if !slices.Equal(persisted.MAC, []byte{0x02, 0x4d, 0x53, 0x42, 0x00, 0x02}) ||
		persisted.MTU == nil || *persisted.MTU != 1400 ||
		persisted.IPv4Pool == nil || *persisted.IPv4Pool != "10.90.0.0/16" ||
		persisted.IPv6Pool == nil || *persisted.IPv6Pool != "fd42:6d73:99::/48" ||
		persisted.IPv4Address != nil || persisted.IPv6Address != nil {
		t.Fatalf("persisted interface = %+v", persisted)
	}

	out, err := sb.Shell(ctx, "ip -o addr show dev eth0")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	stdout := out.Stdout()
	for _, want := range guestAddressExpectations(t, "10.90.", "fd42:6d73:99:") {
		if !strings.Contains(stdout, want) {
			t.Fatalf("guest interface missing %q in %q", want, stdout)
		}
	}
}

func TestNetworkFlatPoolsUnchangedWithoutInterface(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-flat-pools-" + t.Name()
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			IPv4Pool: "10.91.0.0/16",
			IPv6Pool: "fd42:6d73:91::/48",
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	persisted := inspectPersistedInterface(t, ctx, sb)
	if persisted.MAC != nil || persisted.MTU != nil ||
		persisted.IPv4Address != nil || persisted.IPv6Address != nil ||
		persisted.IPv4Pool == nil || *persisted.IPv4Pool != "10.91.0.0/16" ||
		persisted.IPv6Pool == nil || *persisted.IPv6Pool != "fd42:6d73:91::/48" {
		t.Fatalf("persisted interface = %+v", persisted)
	}

	out, err := sb.Shell(ctx, "ip -o addr show dev eth0")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	stdout := out.Stdout()
	for _, want := range guestAddressExpectations(t, "10.91.", "fd42:6d73:91:") {
		if !strings.Contains(stdout, want) {
			t.Fatalf("guest interface missing %q in %q", want, stdout)
		}
	}
}

func TestNetworkFixedAddressOutsidePoolAccepted(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-outside-pool-" + t.Name()
	outside := "10.99.0.2"
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(&microsandbox.NetworkConfig{
			Interface: &microsandbox.InterfaceOverrides{IPv4Address: &outside},
		}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	persisted := inspectPersistedInterface(t, ctx, sb)
	if persisted.IPv4Address == nil || *persisted.IPv4Address != outside {
		t.Fatalf("persisted interface = %+v", persisted)
	}
	out, err := sb.Shell(ctx, "ip -o addr show dev eth0")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), outside+"/") {
		t.Fatalf("guest interface missing fixed address %q in %q", outside, out.Stdout())
	}
}
