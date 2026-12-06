package microsandbox

import (
	"encoding/json"
	"fmt"
	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// NetworkModification edits policy and network settings. Replace excludes other policy fields.
// Removal runs first, followed by prepends in order, appends, and default changes.
type NetworkModification struct {
	// Enabled updates this setting; nil preserves the saved value.
	Enabled *bool
	// Interface updates this setting; nil preserves the saved value.
	Interface *NetworkInterfaceModification
	// PortsReplace updates this setting; nil preserves the saved value.
	PortsReplace []PortBinding
	// PortsAdd updates this setting; nil preserves the saved value.
	PortsAdd []PortBinding
	// PortsRemove updates this setting; nil preserves the saved value.
	PortsRemove []PortBinding
	// DNS updates this setting; nil preserves the saved value.
	DNS *DNSModification
	// TLS updates this setting; nil preserves the saved value.
	TLS *TLSModification
	// Strict updates this setting; nil preserves the saved value.
	Strict *bool
	// MaxTCPConnections updates this setting; nil preserves the saved value.
	MaxTCPConnections *uint64
	// ClearMaxTCPConnections restores the unset value. Cannot be combined with MaxTCPConnections.
	ClearMaxTCPConnections bool
	// MaxInboundTCPConnections updates this setting; nil preserves the saved value.
	MaxInboundTCPConnections *uint64
	// ClearMaxInboundTCPConnections restores the unset value. Cannot be combined with MaxInboundTCPConnections.
	ClearMaxInboundTCPConnections bool
	// MaxUDPConnections updates this setting; nil preserves the saved value.
	MaxUDPConnections *uint64
	// ClearMaxUDPConnections restores the unset value. Cannot be combined with MaxUDPConnections.
	ClearMaxUDPConnections bool
	// TCPAcceptQueueSize updates this setting; nil preserves the saved value.
	TCPAcceptQueueSize *uint32
	// ClearTCPAcceptQueueSize restores the unset value. Cannot be combined with TCPAcceptQueueSize.
	ClearTCPAcceptQueueSize bool
	// RateLimiter updates this setting; nil preserves the saved value.
	RateLimiter *NetworkRateLimitModification
	// ClearRateLimiter restores the unset value. Cannot be combined with RateLimiter.
	ClearRateLimiter bool
	// NAT64Prefixes updates this setting; nil preserves the saved value.
	NAT64Prefixes []string
	// TrustHostCAs updates this setting; nil preserves the saved value.
	TrustHostCAs *bool
	// HTTP updates this setting; nil preserves the saved value.
	HTTP *HTTPModification
	// OutboundProxy updates this setting; nil preserves the saved value.
	OutboundProxy *OutboundProxy
	// ClearOutboundProxy restores the unset value. Cannot be combined with OutboundProxy.
	ClearOutboundProxy bool
	// SecretViolationAction updates this setting; nil preserves the saved value.
	SecretViolationAction *ViolationAction

	Replace *NetworkConfig
	// RulesReplace preserves unspecified defaults. Nil leaves rules unchanged; an empty slice clears them.
	// Cannot be combined with Replace, RulesAdd, RulesPrepend, or RulesRemove.
	RulesReplace   []PolicyRule
	RulesAdd       []PolicyRule
	RulesPrepend   []PolicyRule
	RulesRemove    []PolicyRule
	DefaultEgress  PolicyAction
	DefaultIngress PolicyAction
}

type modifyNetwork struct {
	Settings       map[string]any           `json:"-"`
	Replace        *ffi.CustomNetworkPolicy `json:"replace,omitempty"`
	RulesReplace   *[]ffi.NetworkRule       `json:"rules_replace,omitempty"`
	RulesAdd       []ffi.NetworkRule        `json:"rules_add,omitempty"`
	RulesPrepend   []ffi.NetworkRule        `json:"rules_prepend,omitempty"`
	RulesRemove    []ffi.NetworkRule        `json:"rules_remove,omitempty"`
	DefaultEgress  string                   `json:"default_egress,omitempty"`
	DefaultIngress string                   `json:"default_ingress,omitempty"`
}

func (p modifyNetwork) MarshalJSON() ([]byte, error) {
	type policyFields modifyNetwork
	raw, err := json.Marshal(policyFields(p))
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for key, value := range p.Settings {
		fields[key] = value
	}
	return json.Marshal(fields)
}

func buildModifyNetwork(patch *NetworkModification) (*modifyNetwork, error) {
	if patch == nil {
		return nil, nil
	}
	rules := func(rules []PolicyRule) []ffi.NetworkRule {
		policy := buildFFINetwork(&NetworkConfig{Rules: rules, DefaultEgress: PolicyActionDeny, DefaultIngress: PolicyActionDeny}).CustomPolicy
		return policy.Rules
	}
	settings, err := patch.settingsWire()
	if err != nil {
		return nil, err
	}
	out := &modifyNetwork{Settings: settings, RulesAdd: rules(patch.RulesAdd), RulesPrepend: rules(patch.RulesPrepend), RulesRemove: rules(patch.RulesRemove),
		DefaultEgress: string(patch.DefaultEgress), DefaultIngress: string(patch.DefaultIngress)}
	if patch.RulesReplace != nil {
		replacement := rules(patch.RulesReplace)
		if replacement == nil {
			replacement = []ffi.NetworkRule{}
		}
		out.RulesReplace = &replacement
	}
	if patch.Replace != nil {
		replacement := *patch.Replace
		// Policy builders use empty slices for omitted non-policy collections.
		if len(replacement.DenyDomains) == 0 {
			replacement.DenyDomains = nil
		}
		if len(replacement.DenyDomainSuffixes) == 0 {
			replacement.DenyDomainSuffixes = nil
		}
		if len(replacement.NAT64Prefixes) == 0 {
			replacement.NAT64Prefixes = nil
		}
		if len(replacement.PortBindings) == 0 {
			replacement.PortBindings = nil
		}
		if len(replacement.Ports) == 0 {
			replacement.Ports = nil
		}
		if !networkPolicyOnly(replacement) {
			return nil, fmt.Errorf("network policy replacement accepts only rules and default actions")
		}
		if replacement.DefaultEgress == "" {
			replacement.DefaultEgress = PolicyActionDeny
		}
		if replacement.DefaultIngress == "" {
			replacement.DefaultIngress = PolicyActionAllow
		}
		out.Replace = buildFFINetwork(&replacement).CustomPolicy
	}
	return out, nil
}

// NetworkInterfaceModification preserves omitted settings. Changes take effect at restart or next start.
type NetworkInterfaceModification struct {
	// MAC updates this setting; nil preserves the saved value.
	MAC *[6]byte
	// ClearMAC restores the unset value. Cannot be combined with MAC.
	ClearMAC bool
	// MTU updates this setting; nil preserves the saved value.
	MTU *uint16
	// ClearMTU restores the unset value. Cannot be combined with MTU.
	ClearMTU bool
	// IPv4Address updates this setting; nil preserves the saved value.
	IPv4Address *string
	// ClearIPv4Address restores the unset value. Cannot be combined with IPv4Address.
	ClearIPv4Address bool
	// IPv4Pool updates this setting; nil preserves the saved value.
	IPv4Pool *string
	// ClearIPv4Pool restores the unset value. Cannot be combined with IPv4Pool.
	ClearIPv4Pool bool
	// IPv6Address updates this setting; nil preserves the saved value.
	IPv6Address *string
	// ClearIPv6Address restores the unset value. Cannot be combined with IPv6Address.
	ClearIPv6Address bool
	// IPv6Pool updates this setting; nil preserves the saved value.
	IPv6Pool *string
	// ClearIPv6Pool restores the unset value. Cannot be combined with IPv6Pool.
	ClearIPv6Pool bool
}

func (p NetworkInterfaceModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	if err := putNullable(out, "mac", p.MAC, p.ClearMAC); err != nil {
		return nil, err
	}
	if err := putNullable(out, "mtu", p.MTU, p.ClearMTU); err != nil {
		return nil, err
	}
	if err := putNullable(out, "ipv4_address", p.IPv4Address, p.ClearIPv4Address); err != nil {
		return nil, err
	}
	if err := putNullable(out, "ipv4_pool", p.IPv4Pool, p.ClearIPv4Pool); err != nil {
		return nil, err
	}
	if err := putNullable(out, "ipv6_address", p.IPv6Address, p.ClearIPv6Address); err != nil {
		return nil, err
	}
	return out, putNullable(out, "ipv6_pool", p.IPv6Pool, p.ClearIPv6Pool)
}

// MarshalJSON preserves explicit clears and empty lists.
func (p NetworkInterfaceModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// DNSModification preserves omitted settings. The modification plan reports when changes take effect.
type DNSModification struct {
	// RebindProtection updates this setting; nil preserves the saved value.
	RebindProtection *bool
	// Nameservers updates this setting; nil preserves the saved value.
	Nameservers []string
	// QueryTimeoutMs updates this setting; nil preserves the saved value.
	QueryTimeoutMs *uint64
}

func (p DNSModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	putValue(out, "rebind_protection", p.RebindProtection)
	putList(out, "nameservers", p.Nameservers)
	putValue(out, "query_timeout_ms", p.QueryTimeoutMs)
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p DNSModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// InterceptCAModification preserves omitted settings. The modification plan reports when changes take effect.
type InterceptCAModification struct {
	// CertPath updates this setting; nil preserves the saved value.
	CertPath *string
	// ClearCertPath restores the unset value. Cannot be combined with CertPath.
	ClearCertPath bool
	// KeyPath updates this setting; nil preserves the saved value.
	KeyPath *string
	// ClearKeyPath restores the unset value. Cannot be combined with KeyPath.
	ClearKeyPath bool
}

func (p InterceptCAModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	if err := putNullable(out, "cert_path", p.CertPath, p.ClearCertPath); err != nil {
		return nil, err
	}
	if err := putNullable(out, "key_path", p.KeyPath, p.ClearKeyPath); err != nil {
		return nil, err
	}
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p InterceptCAModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// CertCacheModification preserves omitted settings. The modification plan reports when changes take effect.
type CertCacheModification struct {
	// Capacity updates this setting; nil preserves the saved value.
	Capacity *uint64
	// ValidityHours updates this setting; nil preserves the saved value.
	ValidityHours *uint64
}

func (p CertCacheModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	putValue(out, "capacity", p.Capacity)
	putValue(out, "validity_hours", p.ValidityHours)
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p CertCacheModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// TLSModification preserves omitted settings. The modification plan reports when changes take effect.
type TLSModification struct {
	// Enabled updates this setting; nil preserves the saved value.
	Enabled *bool
	// InterceptedPorts updates this setting; nil preserves the saved value.
	InterceptedPorts []uint16
	// Bypass updates this setting; nil preserves the saved value.
	Bypass []string
	// VerifyUpstream updates this setting; nil preserves the saved value.
	VerifyUpstream *bool
	// BlockQUICOnIntercept updates this setting; nil preserves the saved value.
	BlockQUICOnIntercept *bool
	// UpstreamCACert updates this setting; nil preserves the saved value.
	UpstreamCACert []string
	// ScopedUpstreamCACert updates this setting; nil preserves the saved value.
	ScopedUpstreamCACert []ScopedUpstreamCACert
	// ScopedVerifyUpstream updates this setting; nil preserves the saved value.
	ScopedVerifyUpstream []ScopedVerifyUpstream
	// InterceptCA updates this setting; nil preserves the saved value.
	InterceptCA *InterceptCAModification
	// Cache updates this setting; nil preserves the saved value.
	Cache *CertCacheModification
}

func (p TLSModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	putValue(out, "enabled", p.Enabled)
	putList(out, "intercepted_ports", p.InterceptedPorts)
	putList(out, "bypass", p.Bypass)
	putValue(out, "verify_upstream", p.VerifyUpstream)
	putValue(out, "block_quic_on_intercept", p.BlockQUICOnIntercept)
	putList(out, "upstream_ca_cert", p.UpstreamCACert)
	if p.ScopedUpstreamCACert != nil {
		out["scoped_upstream_ca_cert"] = mapEach(p.ScopedUpstreamCACert, func(entry ScopedUpstreamCACert) map[string]any {
			return map[string]any{"pattern": entry.Pattern, "path": entry.Path}
		})
	}
	if p.ScopedVerifyUpstream != nil {
		out["scoped_verify_upstream"] = mapEach(p.ScopedVerifyUpstream, func(entry ScopedVerifyUpstream) map[string]any {
			return map[string]any{"pattern": entry.Pattern, "verify": entry.Verify}
		})
	}
	putValue(out, "intercept_ca", p.InterceptCA)
	putValue(out, "cache", p.Cache)
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p TLSModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// HTTPModification preserves omitted settings. The modification plan reports when changes take effect.
type HTTPModification struct {
	// DenyResponse updates this setting; nil preserves the saved value.
	DenyResponse *bool
	// DenyMessage updates this setting; nil preserves the saved value.
	DenyMessage *string
	// ClearDenyMessage restores the unset value. Cannot be combined with DenyMessage.
	ClearDenyMessage bool
	// DenyResponseFormat selects text or JSON denial responses.
	DenyResponseFormat *HTTPDenyResponseFormat
	// NetworkDenyMessage updates this setting; nil preserves the saved value.
	NetworkDenyMessage *string
	// ClearNetworkDenyMessage restores the unset value. Cannot be combined with NetworkDenyMessage.
	ClearNetworkDenyMessage bool
	// SecretDenyMessage updates this setting; nil preserves the saved value.
	SecretDenyMessage *string
	// ClearSecretDenyMessage restores the unset value. Cannot be combined with SecretDenyMessage.
	ClearSecretDenyMessage bool
}

func (p HTTPModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	putValue(out, "deny_response", p.DenyResponse)
	if err := putNullable(out, "deny_message", p.DenyMessage, p.ClearDenyMessage); err != nil {
		return nil, err
	}
	putValue(out, "deny_response_format", p.DenyResponseFormat)
	if err := putNullable(out, "network_deny_message", p.NetworkDenyMessage, p.ClearNetworkDenyMessage); err != nil {
		return nil, err
	}
	if err := putNullable(out, "secret_deny_message", p.SecretDenyMessage, p.ClearSecretDenyMessage); err != nil {
		return nil, err
	}
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p HTTPModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// RateLimitModification preserves omitted settings. Changes take effect at restart or next start.
type RateLimitModification struct {
	// Bandwidth updates this setting; nil preserves the saved value.
	Bandwidth *TokenBucketConfig
	// ClearBandwidth restores the unset value. Cannot be combined with Bandwidth.
	ClearBandwidth bool
	// Ops updates this setting; nil preserves the saved value.
	Ops *TokenBucketConfig
	// ClearOps restores the unset value. Cannot be combined with Ops.
	ClearOps bool
}

func (p RateLimitModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	if err := putBucket(out, "bandwidth", p.Bandwidth, p.ClearBandwidth); err != nil {
		return nil, err
	}
	return out, putBucket(out, "ops", p.Ops, p.ClearOps)
}

// putBucket writes a token bucket in its wire form or an explicit clear.
func putBucket(out map[string]any, key string, bucket *TokenBucketConfig, clear bool) error {
	switch {
	case bucket != nil && clear:
		return fmt.Errorf("%s cannot be set and cleared together", key)
	case bucket != nil:
		out[key] = buildFFITokenBucket(bucket)
	case clear:
		out[key] = nil
	}
	return nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p RateLimitModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// NetworkRateLimitModification preserves omitted settings. Changes take effect at restart or next start.
type NetworkRateLimitModification struct {
	// Egress updates this setting; nil preserves the saved value.
	Egress *RateLimitModification
	// ClearEgress restores the unset value. Cannot be combined with Egress.
	ClearEgress bool
	// Ingress updates this setting; nil preserves the saved value.
	Ingress *RateLimitModification
	// ClearIngress restores the unset value. Cannot be combined with Ingress.
	ClearIngress bool
}

func (p NetworkRateLimitModification) wire() (map[string]any, error) {
	out := make(map[string]any)
	if err := putNullable(out, "egress", p.Egress, p.ClearEgress); err != nil {
		return nil, err
	}
	if err := putNullable(out, "ingress", p.Ingress, p.ClearIngress); err != nil {
		return nil, err
	}
	return out, nil
}

// MarshalJSON preserves explicit clears and empty lists.
func (p NetworkRateLimitModification) MarshalJSON() ([]byte, error) {
	return marshalWire(p.wire())
}

// settingsWire renders the restart-backed settings fields, leaving policy edits out.
func (p NetworkModification) settingsWire() (map[string]any, error) {
	out := make(map[string]any)
	putValue(out, "enabled", p.Enabled)
	putValue(out, "interface", p.Interface)
	putPorts(out, "ports_replace", p.PortsReplace)
	putPorts(out, "ports_add", p.PortsAdd)
	putPorts(out, "ports_remove", p.PortsRemove)
	putValue(out, "dns", p.DNS)
	putValue(out, "tls", p.TLS)
	putValue(out, "strict", p.Strict)
	putList(out, "nat64_prefixes", p.NAT64Prefixes)
	putValue(out, "trust_host_cas", p.TrustHostCAs)
	putValue(out, "http", p.HTTP)
	if p.SecretViolationAction != nil {
		action := *p.SecretViolationAction
		if action == ViolationActionDefault {
			action = ViolationActionBlockAndLog
		}
		out["secret_violation_action"] = action
	}
	if err := putNullable(out, "max_tcp_connections", p.MaxTCPConnections, p.ClearMaxTCPConnections); err != nil {
		return nil, err
	}
	if err := putNullable(out, "max_inbound_tcp_connections", p.MaxInboundTCPConnections, p.ClearMaxInboundTCPConnections); err != nil {
		return nil, err
	}
	if err := putNullable(out, "max_udp_connections", p.MaxUDPConnections, p.ClearMaxUDPConnections); err != nil {
		return nil, err
	}
	if err := putNullable(out, "tcp_accept_queue_size", p.TCPAcceptQueueSize, p.ClearTCPAcceptQueueSize); err != nil {
		return nil, err
	}
	if err := putNullable(out, "rate_limiter", p.RateLimiter, p.ClearRateLimiter); err != nil {
		return nil, err
	}
	return out, putProxy(out, "outbound_proxy", p.OutboundProxy, p.ClearOutboundProxy)
}

// putPorts writes published-port mappings, defaulting the bind address and protocol.
func putPorts(out map[string]any, key string, ports []PortBinding) {
	if ports == nil {
		return
	}
	out[key] = mapEach(ports, func(port PortBinding) map[string]any {
		bind, protocol := port.Bind, port.Protocol
		if bind == "" {
			bind = "127.0.0.1"
		}
		if protocol == "" {
			protocol = PortProtocolTCP
		}
		return map[string]any{
			"host_port":  port.HostPort,
			"guest_port": port.GuestPort,
			"host_bind":  bind,
			"protocol":   protocol,
		}
	})
}

// putProxy writes an outbound proxy in its wire form or an explicit clear.
func putProxy(out map[string]any, key string, proxy *OutboundProxy, clear bool) error {
	switch {
	case proxy != nil && clear:
		return fmt.Errorf("%s cannot be set and cleared together", key)
	case proxy == nil && clear:
		out[key] = nil
	case proxy == nil:
		return nil
	default:
		wire := map[string]any{"protocol": proxy.protocol, "address": proxy.address}
		if proxy.userID != "" {
			wire["user_id"] = proxy.userID
		}
		if proxy.hasCredentials {
			wire["credentials"] = map[string]any{
				"username": proxy.username,
				"password": map[string]string{"kind": proxy.password.kind, "var": proxy.password.varName},
			}
		}
		out[key] = wire
	}
	return nil
}

// putValue writes a supplied value, leaving an omitted one out.
func putValue[T any](out map[string]any, key string, value *T) {
	if value != nil {
		out[key] = *value
	}
}

// putNullable writes a supplied value or an explicit clear, rejecting both at once.
func putNullable[T any](out map[string]any, key string, value *T, clear bool) error {
	switch {
	case value != nil && clear:
		return fmt.Errorf("%s cannot be set and cleared together", key)
	case value != nil:
		out[key] = *value
	case clear:
		out[key] = nil
	}
	return nil
}

// putList writes a supplied list, preserving an empty list as a clear and omitting nil.
func putList[T any](out map[string]any, key string, values []T) {
	if values != nil {
		out[key] = values
	}
}

func mapEach[T, R any](values []T, convert func(T) R) []R {
	out := make([]R, 0, len(values))
	for _, value := range values {
		out = append(out, convert(value))
	}
	return out
}

func marshalWire(value map[string]any, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	return json.Marshal(value)
}
