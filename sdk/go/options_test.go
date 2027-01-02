package microsandbox

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestWithImage(t *testing.T) {
	o := SandboxConfig{}
	WithImage("python:3.12")(&o)
	if o.Image != "python:3.12" {
		t.Errorf("got %q, want %q", o.Image, "python:3.12")
	}
}

func TestBranchIntegrityOption(t *testing.T) {
	var options forkOptions
	if options.recordIntegrity {
		t.Fatal("branch integrity must be opt-in")
	}
	WithForkIntegrity()(&options)
	if !options.recordIntegrity {
		t.Fatal("explicit branch integrity option was lost")
	}
}

func TestDedicatedRestoreOptions(t *testing.T) {
	var config RestoreConfig
	WithCowMemory()(&config)
	WithExternalMountPolicy(ExternalMountRelaxed)(&config)
	WithAllowMissingResources()(&config)
	wire := buildFFIRestoreOptions("saved", config)
	if !wire.Forked || !wire.AllowMissingResources || wire.ExternalMountPolicy != "relaxed" || wire.Snapshot != "saved" {
		t.Fatal("restore options were lost")
	}
	typ := reflect.TypeOf(SandboxConfig{})
	for _, name := range []string{"Snapshot", "Forked", "ExternalMountPolicy"} {
		if _, ok := typ.FieldByName(name); ok {
			t.Fatalf("creation still exposes %s", name)
		}
	}
}

func TestRestoreCowMemoryAliases(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config RestoreConfig
		option RestoreOption
		want   bool
	}{
		{"default", RestoreConfig{}, nil, false},
		{"canonical option", RestoreConfig{}, WithCowMemory(), true},
		{"legacy option", RestoreConfig{}, WithForked(), true},
		{"canonical field", RestoreConfig{CowMemory: true}, nil, true},
		{"legacy field", RestoreConfig{Forked: true}, nil, true},
		{"both fields", RestoreConfig{CowMemory: true, Forked: true}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := tc.config
			if tc.option != nil {
				tc.option(&config)
			}
			if got := buildFFIRestoreOptions("saved", config).Forked; got != tc.want {
				t.Fatalf("wire CoW memory = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWithRootDiskManaged(t *testing.T) {
	o := SandboxConfig{}
	WithRootDisk(RootDisk.Managed(8192))(&o)
	if o.RootDisk == nil {
		t.Fatal("RootDisk = nil, want managed config")
	}
	if o.RootDisk.Kind() != RootDiskKindManaged {
		t.Errorf("Kind = %v, want RootDiskKindManaged", o.RootDisk.Kind())
	}
	if o.RootDisk.SizeMiB != 8192 || !o.RootDisk.sizeSet {
		t.Errorf("SizeMiB = %d (set=%v), want 8192 explicit", o.RootDisk.SizeMiB, o.RootDisk.sizeSet)
	}
}

func TestWithRootDiskTmpfs(t *testing.T) {
	o := SandboxConfig{}
	WithRootDisk(RootDisk.Tmpfs(RootDiskTmpfsOptions{SizeMiB: 512}))(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindTmpfs {
		t.Fatalf("RootDisk = %#v, want tmpfs config", o.RootDisk)
	}
	if o.RootDisk.SizeMiB != 512 {
		t.Errorf("SizeMiB = %d, want 512", o.RootDisk.SizeMiB)
	}
}

func TestWithRootDiskTmpfsDefaultSize(t *testing.T) {
	o := SandboxConfig{}
	WithRootDisk(RootDisk.Tmpfs(RootDiskTmpfsOptions{}))(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindTmpfs {
		t.Fatalf("RootDisk = %#v, want tmpfs config", o.RootDisk)
	}
	if o.RootDisk.sizeSet {
		t.Error("sizeSet = true, want false (runtime default)")
	}
}

func TestWithRootDiskDiskImage(t *testing.T) {
	o := SandboxConfig{}
	WithRootDisk(RootDisk.Disk("./scratch.img", RootDiskImageOptions{Format: "raw", Fstype: "ext4"}))(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindDiskImage {
		t.Fatalf("RootDisk = %#v, want disk-image config", o.RootDisk)
	}
	if o.RootDisk.Path != "./scratch.img" || o.RootDisk.Format != "raw" || o.RootDisk.Fstype != "ext4" {
		t.Errorf("disk-image fields = %#v", o.RootDisk)
	}
}

func TestWithRootDiskFlat(t *testing.T) {
	o := SandboxConfig{}
	WithRootDisk(RootDisk.Flat(RootDiskFlatOptions{
		SizeMiB: 8192,
		Fstype:  "ext4",
		Clone:   FlatCloneReflink,
	}))(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindFlat {
		t.Fatalf("RootDisk = %#v, want flat config", o.RootDisk)
	}
	if o.RootDisk.SizeMiB != 8192 || o.RootDisk.Fstype != "ext4" || o.RootDisk.Clone != FlatCloneReflink {
		t.Errorf("flat fields = %#v", o.RootDisk)
	}
}

func TestWithOCIUpperSizeIsManagedRootDiskAlias(t *testing.T) {
	o := SandboxConfig{}
	WithOCIUpperSize(8192)(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindManaged {
		t.Fatalf("RootDisk = %#v, want managed config", o.RootDisk)
	}
	if o.RootDisk.SizeMiB != 8192 || !o.RootDisk.sizeSet {
		t.Errorf("SizeMiB = %d (set=%v), want 8192 explicit", o.RootDisk.SizeMiB, o.RootDisk.sizeSet)
	}
}

func TestWithOCIUpperSizeZeroIsExplicit(t *testing.T) {
	o := SandboxConfig{}
	WithOCIUpperSize(0)(&o)
	if o.RootDisk == nil || o.RootDisk.Kind() != RootDiskKindManaged {
		t.Fatalf("RootDisk = %#v, want managed config", o.RootDisk)
	}
	if o.RootDisk.SizeMiB != 0 || !o.RootDisk.sizeSet {
		t.Errorf("SizeMiB = %d (set=%v), want explicit 0", o.RootDisk.SizeMiB, o.RootDisk.sizeSet)
	}
}

func TestWithImageDisk(t *testing.T) {
	o := SandboxConfig{}
	WithImageDisk("./alpine.raw", "ext4")(&o)
	if o.Image != "./alpine.raw" {
		t.Errorf("Image = %q, want %q", o.Image, "./alpine.raw")
	}
	if o.ImageFstype != "ext4" {
		t.Errorf("ImageFstype = %q, want %q", o.ImageFstype, "ext4")
	}
}

func TestWithSnapshotDiskOnly(t *testing.T) {
	o := RestoreConfig{}
	WithSnapshotDiskOnly()(&o)
	if !o.SnapshotDiskOnly {
		t.Fatal("SnapshotDiskOnly = false, want true")
	}
}

func TestWithMemory(t *testing.T) {
	o := SandboxConfig{}
	WithMemory(512)(&o)
	if o.MemoryMiB != 512 {
		t.Errorf("got %d, want 512", o.MemoryMiB)
	}
}

func TestWithMaxMemory(t *testing.T) {
	o := SandboxConfig{}
	WithMaxMemory(4096)(&o)
	if o.MaxMemoryMiB != 4096 {
		t.Errorf("got %d, want 4096", o.MaxMemoryMiB)
	}
}

func TestWithCPUs(t *testing.T) {
	o := SandboxConfig{}
	WithCPUs(2)(&o)
	if o.CPUs != 2 {
		t.Errorf("got %d, want 2", o.CPUs)
	}
}

func TestWithMaxCPUs(t *testing.T) {
	o := SandboxConfig{}
	WithMaxCPUs(8)(&o)
	if o.MaxCPUs != 8 {
		t.Errorf("got %d, want 8", o.MaxCPUs)
	}
}

func TestWithCPUPlacement(t *testing.T) {
	o := SandboxConfig{}
	WithCPUPlacement(CPUPlacementSpread)(&o)
	if o.CPUPlacement != CPUPlacementSpread {
		t.Errorf("got %q, want %q", o.CPUPlacement, CPUPlacementSpread)
	}
}

func TestWithPlacementProfile(t *testing.T) {
	o := SandboxConfig{}
	WithPlacementProfile("latency")(&o)
	if o.PlacementProfile != "latency" {
		t.Errorf("got %q, want %q", o.PlacementProfile, "latency")
	}
}

func TestWithTHP(t *testing.T) {
	o := SandboxConfig{}
	WithTHP(THPAlways)(&o)
	if o.THP != THPAlways {
		t.Errorf("got %q, want %q", o.THP, THPAlways)
	}
}

func TestWithWorkdir(t *testing.T) {
	o := SandboxConfig{}
	WithWorkdir("/app")(&o)
	if o.Workdir != "/app" {
		t.Errorf("got %q, want %q", o.Workdir, "/app")
	}
}

func TestWithEnvMerge(t *testing.T) {
	o := SandboxConfig{}
	WithEnv(map[string]string{"A": "1", "B": "2"})(&o)
	WithEnv(map[string]string{"B": "overwritten", "C": "3"})(&o)

	want := map[string]string{"A": "1", "B": "overwritten", "C": "3"}
	if !reflect.DeepEqual(o.Env, want) {
		t.Errorf("got %v, want %v", o.Env, want)
	}
}

func TestWithEnvNilInitial(t *testing.T) {
	o := SandboxConfig{}
	if o.Env != nil {
		t.Fatal("Env should start nil")
	}
	WithEnv(map[string]string{"K": "V"})(&o)
	if o.Env["K"] != "V" {
		t.Error("WithEnv should initialise map when Env is nil")
	}
}

func TestWithExecCwd(t *testing.T) {
	o := ExecConfig{}
	WithExecCwd("/tmp")(&o)
	if o.Cwd != "/tmp" {
		t.Errorf("got %q, want %q", o.Cwd, "/tmp")
	}
}

func TestWithExecTimeout(t *testing.T) {
	o := ExecConfig{}
	WithExecTimeout(30 * time.Second)(&o)
	if o.Timeout != 30*time.Second {
		t.Errorf("got %v, want 30s", o.Timeout)
	}
}

func TestWithExecTTY(t *testing.T) {
	o := ExecConfig{}
	WithExecTTY(true)(&o)
	if !o.TTY {
		t.Fatal("TTY should be enabled")
	}
	WithExecTTY(false)(&o)
	if o.TTY {
		t.Fatal("TTY should be disabled")
	}
}

func TestWithAttachUser(t *testing.T) {
	o := AttachConfig{}
	WithAttachUser("dev")(&o)
	if o.User != "dev" {
		t.Errorf("got %q, want %q", o.User, "dev")
	}
}

func TestWithAttachCwd(t *testing.T) {
	o := AttachConfig{}
	WithAttachCwd("/app")(&o)
	if o.Cwd != "/app" {
		t.Errorf("got %q, want %q", o.Cwd, "/app")
	}
}

func TestWithAttachDetachKeys(t *testing.T) {
	o := AttachConfig{}
	WithAttachDetachKeys("ctrl-q")(&o)
	if o.DetachKeys != "ctrl-q" {
		t.Errorf("got %q, want %q", o.DetachKeys, "ctrl-q")
	}
}

func TestWithAttachEnvMerges(t *testing.T) {
	o := AttachConfig{}
	if o.Env != nil {
		t.Fatal("Env should start nil")
	}
	WithAttachEnv(map[string]string{"A": "1", "B": "2"})(&o)
	WithAttachEnv(map[string]string{"B": "overwritten", "C": "3"})(&o)

	want := map[string]string{"A": "1", "B": "overwritten", "C": "3"}
	if !reflect.DeepEqual(o.Env, want) {
		t.Errorf("got %v, want %v", o.Env, want)
	}
}

func TestWithVolumeQuota(t *testing.T) {
	o := VolumeConfig{}
	WithVolumeQuota(1024)(&o)
	if o.QuotaMiB != 1024 {
		t.Errorf("got %d, want 1024", o.QuotaMiB)
	}
}

func TestWithDetached(t *testing.T) {
	o := SandboxConfig{}
	if o.Detached {
		t.Fatal("Detached should start false")
	}
	WithDetached()(&o)
	if !o.Detached {
		t.Error("WithDetached should set Detached to true")
	}
}

func TestWithReplace(t *testing.T) {
	o := SandboxConfig{}
	WithReplace()(&o)
	if !o.Replace {
		t.Error("WithReplace should set Replace to true")
	}
	if o.ReplaceWithTimeout != nil {
		t.Errorf("WithReplace should leave ReplaceWithTimeout nil, got %v", *o.ReplaceWithTimeout)
	}
}

func TestWithReplaceWithTimeout(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
	}{
		{"five seconds", 5 * time.Second},
		{"zero (immediate SIGKILL)", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := SandboxConfig{}
			WithReplaceWithTimeout(tc.timeout)(&o)
			if !o.Replace {
				t.Error("WithReplaceWithTimeout should imply Replace")
			}
			if o.ReplaceWithTimeout == nil {
				t.Fatal("ReplaceWithTimeout should be set")
			}
			if *o.ReplaceWithTimeout != tc.timeout {
				t.Errorf("ReplaceWithTimeout: got %v, want %v", *o.ReplaceWithTimeout, tc.timeout)
			}
		})
	}
}

func TestWithPortsMerge(t *testing.T) {
	o := SandboxConfig{}
	WithPorts(map[uint16]uint16{8080: 80})(&o)
	WithPorts(map[uint16]uint16{9090: 90})(&o)
	if o.Ports[8080] != 80 {
		t.Errorf("Ports[8080]: got %d, want 80", o.Ports[8080])
	}
	if o.Ports[9090] != 90 {
		t.Errorf("Ports[9090]: got %d, want 90", o.Ports[9090])
	}
}

func TestWithPortsNilInitial(t *testing.T) {
	o := SandboxConfig{}
	if o.Ports != nil {
		t.Fatal("Ports should start nil")
	}
	WithPorts(map[uint16]uint16{3000: 3000})(&o)
	if o.Ports[3000] != 3000 {
		t.Error("WithPorts should initialise map when Ports is nil")
	}
}

func TestWithPortBindings(t *testing.T) {
	o := SandboxConfig{}
	WithPortBindings(
		PortBinding{Bind: "0.0.0.0", HostPort: 8080, GuestPort: 80},
		PortBinding{Bind: "::", HostPort: 5353, GuestPort: 53, Protocol: PortProtocolUDP},
	)(&o)

	if len(o.PortBindings) != 2 {
		t.Fatalf("PortBindings len = %d, want 2", len(o.PortBindings))
	}
	if o.PortBindings[0].Bind != "0.0.0.0" || o.PortBindings[0].HostPort != 8080 || o.PortBindings[0].GuestPort != 80 {
		t.Fatalf("PortBindings[0] = %#v", o.PortBindings[0])
	}
	if o.PortBindings[1].Protocol != PortProtocolUDP {
		t.Fatalf("PortBindings[1].Protocol = %q, want udp", o.PortBindings[1].Protocol)
	}
}

func TestWithNetwork(t *testing.T) {
	o := SandboxConfig{}
	net := NetworkPolicy.FromProfiles(NetworkProfilePublic)
	WithNetwork(net)(&o)
	if o.Network != net {
		t.Error("WithNetwork should set the Network pointer")
	}
}

func TestWithNetworkNilClearsPolicy(t *testing.T) {
	o := SandboxConfig{Network: NetworkPolicy.AllowAll()}
	WithNetwork(nil)(&o)
	if o.Network != nil {
		t.Error("WithNetwork(nil) should clear Network")
	}
}

func TestWithProxy(t *testing.T) {
	proxy := SOCKS5Proxy("127.0.0.1:1080")
	var o SandboxConfig
	WithProxy(proxy)(&o)
	if o.Proxy != proxy {
		t.Error("WithProxy should set the Proxy pointer")
	}
}

func TestSOCKS4ProxyOptions(t *testing.T) {
	proxy := SOCKS4Proxy("127.0.0.1:1080", SOCKS4ProxyOptions{UserID: "sandbox"})
	if proxy.protocol != "socks4" || proxy.address != "127.0.0.1:1080" || proxy.userID != "sandbox" {
		t.Fatalf("SOCKS4Proxy: got %+v", proxy)
	}
}

func TestSOCKS5ProxyCredentials(t *testing.T) {
	proxy := SOCKS5Proxy("127.0.0.1:1080").Credentials("sandbox", SecretSourceEnv("SOCKS5_PASSWORD"))
	if proxy.protocol != "socks5" || proxy.username != "sandbox" || proxy.password.kind != "env" || proxy.password.varName != "SOCKS5_PASSWORD" || !proxy.hasCredentials {
		t.Fatalf("SOCKS5Proxy credentials: got %+v", proxy)
	}
}

func TestHTTPConnectProxyCredentials(t *testing.T) {
	proxy := HTTPConnectProxy("127.0.0.1:3128").Credentials("sandbox", SecretSourceEnv("HTTP_CONNECT_PASSWORD"))
	if proxy.protocol != "http_connect" || proxy.username != "sandbox" || proxy.password.kind != "env" || proxy.password.varName != "HTTP_CONNECT_PASSWORD" || !proxy.hasCredentials {
		t.Fatalf("HTTPConnectProxy credentials: got %+v", proxy)
	}
}

func TestHTTPConnectProxyStoreCredentials(t *testing.T) {
	proxy := HTTPConnectProxy("127.0.0.1:3128").Credentials("sandbox", SecretSourceStore("proxy/http"))
	if proxy.protocol != "http_connect" || proxy.password.kind != "store" || proxy.password.reference != "proxy/http" || !proxy.hasCredentials {
		t.Fatalf("HTTPConnectProxy store credentials: got %+v", proxy)
	}
}

func TestSOCKS5ProxyStoreCredentials(t *testing.T) {
	proxy := SOCKS5Proxy("127.0.0.1:1080").Credentials("sandbox", SecretSourceStore("proxy/production"))
	if proxy.password.kind != "store" || proxy.password.reference != "proxy/production" || !proxy.hasCredentials {
		t.Fatalf("SOCKS5Proxy store credentials: got %+v", proxy)
	}
}

func TestNetworkPolicyFactory(t *testing.T) {
	if got := NetworkPolicy.None(); got.DefaultEgress != PolicyActionDeny || got.DefaultIngress != PolicyActionDeny {
		t.Fatalf("None defaults = %q/%q", got.DefaultEgress, got.DefaultIngress)
	}
	if got := NetworkPolicy.AllowAll(); got.DefaultEgress != PolicyActionAllow || got.DefaultIngress != PolicyActionAllow {
		t.Fatalf("AllowAll defaults = %q/%q", got.DefaultEgress, got.DefaultIngress)
	}
	got := NetworkPolicy.FromProfiles(NetworkProfileHost, NetworkProfilePrivate, NetworkProfilePublic, NetworkProfilePrivate)
	if len(got.Rules) != 4 {
		t.Fatalf("FromProfiles rules = %d, want 4", len(got.Rules))
	}
	dns := got.Rules[0]
	if dns.Destination != "host" || dns.Port != "53" || len(dns.Protocols) != 2 || dns.Protocols[0] != PolicyProtocolUDP || dns.Protocols[1] != PolicyProtocolTCP {
		t.Errorf("DNS rule = %#v, want host UDP+TCP/53", dns)
	}
	wantProfiles := []string{"public", "private", "host"}
	for i, destination := range wantProfiles {
		rule := got.Rules[i+1]
		if rule.Destination != destination {
			t.Errorf("profile rule %d destination = %q, want %q", i, rule.Destination, destination)
		}
		if rule.Port != "" || len(rule.Protocols) != 0 {
			t.Errorf("profile rule %d has unexpected transport filters: %#v", i, rule)
		}
	}
}

func TestDNSRuleFactory(t *testing.T) {
	allow := Rule.AllowDNS()
	deny := Rule.DenyDNS()
	if allow.Action != PolicyActionAllow || deny.Action != PolicyActionDeny {
		t.Fatalf("DNS actions = %q/%q", allow.Action, deny.Action)
	}
	if allow.Destination != "host" || allow.Port != "53" {
		t.Fatalf("AllowDNS = %#v", allow)
	}
	if len(allow.Protocols) != 2 || allow.Protocols[0] != PolicyProtocolUDP || allow.Protocols[1] != PolicyProtocolTCP {
		t.Fatalf("AllowDNS protocols = %#v", allow.Protocols)
	}
}

func TestNetworkPolicyProfilesRejectUnknownValue(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("FromProfiles should panic for an unknown typed value")
		}
	}()
	NetworkPolicy.FromProfiles(NetworkProfile("bogus"))
}

func TestNetworkPolicyProfilesCheckedRejectsUnknownValue(t *testing.T) {
	config, err := NetworkPolicy.FromProfilesChecked(NetworkProfilePublic, NetworkProfile("bogus"))
	if err == nil {
		t.Fatal("FromProfilesChecked should return an error for an unknown typed value")
	}
	if config != nil {
		t.Fatalf("FromProfilesChecked config = %#v, want nil", config)
	}
	if got, want := err.Error(), `microsandbox: unknown network profile "bogus"`; got != want {
		t.Fatalf("FromProfilesChecked error = %q, want %q", got, want)
	}
}

func TestNetworkPolicyProfilesCheckedMatchesFromProfiles(t *testing.T) {
	got, err := NetworkPolicy.FromProfilesChecked(NetworkProfileHost, NetworkProfilePublic, NetworkProfileHost)
	if err != nil {
		t.Fatalf("FromProfilesChecked returned an unexpected error: %v", err)
	}
	want := NetworkPolicy.FromProfiles(NetworkProfileHost, NetworkProfilePublic, NetworkProfileHost)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FromProfilesChecked = %#v, want %#v", got, want)
	}
}

func TestWithSecrets(t *testing.T) {
	o := SandboxConfig{}
	s1 := Secret.Env("API_KEY", "sk-secret", SecretEnvOptions{Allow: []string{"api.example.com"}})
	s2 := Secret.Env("DB_PASS", "hunter2", SecretEnvOptions{})
	WithSecrets(s1)(&o)
	WithSecrets(s2)(&o)
	if len(o.Secrets) != 2 {
		t.Fatalf("want 2 secrets, got %d", len(o.Secrets))
	}
	if o.Secrets[0].EnvVar != "API_KEY" {
		t.Errorf("Secrets[0].EnvVar: got %q", o.Secrets[0].EnvVar)
	}
	if o.Secrets[0].Allow[0] != "api.example.com" {
		t.Errorf("Secrets[0].Allow[0]: got %q", o.Secrets[0].Allow[0])
	}
	if o.Secrets[1].EnvVar != "DB_PASS" {
		t.Errorf("Secrets[1].EnvVar: got %q", o.Secrets[1].EnvVar)
	}
}

func TestSecretEnvFactory(t *testing.T) {
	rt := true
	s := Secret.Env("TOK", "val", SecretEnvOptions{
		Allow:              []string{"a.com", "b.com", "*.corp"},
		Placeholder:        "$TOK",
		RequireTLSIdentity: &rt,
		Substitution: SecretSubstitution{
			HeaderFields: []string{"authorization"},
		},
	})
	if s.EnvVar != "TOK" || s.Value != "val" {
		t.Errorf("EnvVar/Value: got %q/%q", s.EnvVar, s.Value)
	}
	if len(s.Allow) != 3 || s.Allow[0] != "a.com" {
		t.Errorf("Allow: got %v", s.Allow)
	}
	if s.Allow[2] != "*.corp" {
		t.Errorf("Allow wildcard: got %v", s.Allow)
	}
	if s.Placeholder != "$TOK" {
		t.Errorf("Placeholder: got %q", s.Placeholder)
	}
	if s.RequireTLSIdentity == nil || !*s.RequireTLSIdentity {
		t.Error("RequireTLSIdentity should be true")
	}
	if len(s.Substitution.HeaderFields) != 1 || s.Substitution.HeaderFields[0] != "authorization" {
		t.Errorf("Substitution.HeaderFields: got %v", s.Substitution.HeaderFields)
	}
}

func TestWithPatches(t *testing.T) {
	o := SandboxConfig{}
	p1 := Patch.Text("/etc/foo", "bar\n", PatchOptions{})
	p2 := Patch.Mkdir("/var/run/app", PatchOptions{})
	WithPatches(p1, p2)(&o)
	if len(o.Patches) != 2 {
		t.Fatalf("want 2 patches, got %d", len(o.Patches))
	}
	if o.Patches[0].Kind != "text" {
		t.Errorf("Patches[0].Kind: got %q", o.Patches[0].Kind)
	}
	if o.Patches[1].Kind != "mkdir" {
		t.Errorf("Patches[1].Kind: got %q", o.Patches[1].Kind)
	}
}

func TestPatchFactoryKinds(t *testing.T) {
	mode := uint32(0o644)
	cases := []struct {
		patch PatchConfig
		kind  PatchKind
	}{
		{Patch.Text("/a", "x", PatchOptions{Mode: &mode, Replace: true}), PatchKindText},
		{Patch.Append("/b", "y"), PatchKindAppend},
		{Patch.Mkdir("/c", PatchOptions{}), PatchKindMkdir},
		{Patch.Remove("/d"), PatchKindRemove},
		{Patch.Symlink("/target", "/link", PatchOptions{}), PatchKindSymlink},
		{Patch.CopyFile("./src", "/dst", PatchOptions{Mode: &mode}), PatchKindCopyFile},
		{Patch.CopyDir("./src", "/dst", PatchOptions{Replace: true}), PatchKindCopyDir},
	}
	for _, c := range cases {
		if c.patch.Kind != c.kind {
			t.Errorf("Kind: got %q, want %q", c.patch.Kind, c.kind)
		}
	}
}

func TestPatchTextFields(t *testing.T) {
	mode := uint32(0o755)
	p := Patch.Text("/etc/conf", "data\n", PatchOptions{Mode: &mode, Replace: true})
	if p.Path != "/etc/conf" {
		t.Errorf("Path: got %q", p.Path)
	}
	if p.Content != "data\n" {
		t.Errorf("Content: got %q", p.Content)
	}
	if p.Mode == nil || *p.Mode != 0o755 {
		t.Errorf("Mode: got %v", p.Mode)
	}
	if !p.Replace {
		t.Error("Replace should be true")
	}
}

func TestPatchSymlinkFields(t *testing.T) {
	p := Patch.Symlink("/usr/bin/python3", "/usr/bin/python", PatchOptions{Replace: true})
	if p.Target != "/usr/bin/python3" {
		t.Errorf("Target: got %q", p.Target)
	}
	if p.Link != "/usr/bin/python" {
		t.Errorf("Link: got %q", p.Link)
	}
	if !p.Replace {
		t.Error("Replace should be true")
	}
}

func TestPatchCopyFileFields(t *testing.T) {
	p := Patch.CopyFile("./cert.pem", "/etc/ssl/cert.pem", PatchOptions{})
	if p.Src != "./cert.pem" {
		t.Errorf("Src: got %q", p.Src)
	}
	if p.Dst != "/etc/ssl/cert.pem" {
		t.Errorf("Dst: got %q", p.Dst)
	}
	if p.Mode != nil {
		t.Error("Mode should be nil when not provided")
	}
}

func TestNetworkConfigProfiles(t *testing.T) {
	n := NetworkPolicy.FromProfiles(NetworkProfilePublic, NetworkProfilePrivate)
	o := SandboxConfig{}
	WithNetwork(n)(&o)
	if len(o.Network.Rules) != 3 {
		t.Fatalf("Rules len = %d, want DNS + two profiles", len(o.Network.Rules))
	}
}

func TestNetworkConfigDNS(t *testing.T) {
	n := &NetworkConfig{
		DenyDomains:        []string{"evil.com"},
		DenyDomainSuffixes: []string{".ads"},
	}
	if n.DenyDomains[0] != "evil.com" {
		t.Errorf("DenyDomains[0]: got %q", n.DenyDomains[0])
	}
	if n.DenyDomainSuffixes[0] != ".ads" {
		t.Errorf("DenyDomainSuffixes[0]: got %q", n.DenyDomainSuffixes[0])
	}
}

func TestNetworkConfigCustomRules(t *testing.T) {
	n := &NetworkConfig{
		DefaultEgress:  PolicyActionDeny,
		DefaultIngress: PolicyActionAllow,
		Rules: []PolicyRule{
			{
				Action:      PolicyActionAllow,
				Direction:   PolicyDirectionEgress,
				Destination: "api.example.com",
				Protocol:    PolicyProtocolTCP,
				Port:        "443",
			},
			{
				Action:      PolicyActionDeny,
				Direction:   PolicyDirectionEgress,
				Destination: ".ads",
				Ports:       []string{"8000-9000"},
				Protocols:   []PolicyProtocol{PolicyProtocolTCP, PolicyProtocolUDP},
			},
		},
	}
	if n.DefaultEgress != PolicyActionDeny {
		t.Errorf("DefaultEgress: got %q", n.DefaultEgress)
	}
	if n.DefaultIngress != PolicyActionAllow {
		t.Errorf("DefaultIngress: got %q", n.DefaultIngress)
	}
	r0 := n.Rules[0]
	if r0.Action != PolicyActionAllow || r0.Destination != "api.example.com" || r0.Port != "443" {
		t.Errorf("Rule[0]: got %+v", r0)
	}
	r1 := n.Rules[1]
	if r1.Ports[0] != "8000-9000" || len(r1.Protocols) != 2 {
		t.Errorf("Rule[1]: got %+v", r1)
	}
}

func TestTlsConfigFields(t *testing.T) {
	boolTrue := true
	tls := &TLSConfig{
		Bypass:           []string{"*.internal"},
		VerifyUpstream:   &boolTrue,
		InterceptedPorts: []uint16{443, 8443},
		BlockQUIC:        &boolTrue,
		CACert:           "/ca.pem",
		CAKey:            "/ca.key",
		UpstreamCACerts:  []string{"/corp.pem"},
		ScopedUpstreamCACerts: []ScopedUpstreamCACert{
			{Pattern: "*.internal", Path: "/internal.pem"},
		},
		ScopedVerifyUpstream: []ScopedVerifyUpstream{
			{Pattern: "*.preview.internal", Verify: false},
		},
	}
	if tls.Bypass[0] != "*.internal" {
		t.Errorf("Bypass[0]: got %q", tls.Bypass[0])
	}
	if tls.VerifyUpstream == nil || !*tls.VerifyUpstream {
		t.Error("VerifyUpstream should be true")
	}
	if len(tls.InterceptedPorts) != 2 {
		t.Errorf("InterceptedPorts: got %v", tls.InterceptedPorts)
	}
	if tls.CACert != "/ca.pem" {
		t.Errorf("CACert: got %q", tls.CACert)
	}
	if tls.UpstreamCACerts[0] != "/corp.pem" {
		t.Errorf("UpstreamCACerts[0]: got %q", tls.UpstreamCACerts[0])
	}
	if tls.ScopedUpstreamCACerts[0].Pattern != "*.internal" {
		t.Errorf("ScopedUpstreamCACerts[0]: got %+v", tls.ScopedUpstreamCACerts[0])
	}
	if tls.ScopedVerifyUpstream[0].Pattern != "*.preview.internal" {
		t.Errorf("ScopedVerifyUpstream[0]: got %+v", tls.ScopedVerifyUpstream[0])
	}
}

func TestWithShell(t *testing.T) {
	o := SandboxConfig{}
	WithShell("/bin/bash")(&o)
	if o.Shell != "/bin/bash" {
		t.Errorf("Shell: got %q", o.Shell)
	}
}

func TestWithEntrypoint(t *testing.T) {
	o := SandboxConfig{}
	WithEntrypoint("/usr/bin/python", "-m", "myapp")(&o)
	if len(o.Entrypoint) != 3 || o.Entrypoint[0] != "/usr/bin/python" {
		t.Errorf("Entrypoint: got %v", o.Entrypoint)
	}
}

func TestWithCmd(t *testing.T) {
	o := SandboxConfig{}
	WithCmd("worker.py", "--once")(&o)
	if len(o.Cmd) != 2 || o.Cmd[0] != "worker.py" {
		t.Errorf("Cmd: got %v", o.Cmd)
	}

	WithCmd()(&o)
	if o.Cmd == nil || len(o.Cmd) != 0 {
		t.Errorf("Cmd clear: got %#v", o.Cmd)
	}
}

func TestWithInitFactories(t *testing.T) {
	o := SandboxConfig{}
	WithInit(Init.Auto())(&o)
	if o.Init == nil || o.Init.Cmd != "auto" {
		t.Fatalf("Auto init: got %+v", o.Init)
	}
	o2 := SandboxConfig{}
	WithInit(Init.Cmd("/sbin/init", InitOptions{
		Args: []string{"--daemon"},
		Env:  map[string]string{"FOO": "BAR"},
	}))(&o2)
	if o2.Init == nil || o2.Init.Cmd != "/sbin/init" {
		t.Fatalf("Cmd init: got %+v", o2.Init)
	}
	if o2.Init.Args[0] != "--daemon" || o2.Init.Env["FOO"] != "BAR" {
		t.Errorf("Cmd init args/env: got %+v", o2.Init)
	}
}

func TestSandboxConfigUnmarshalJSONIncludesPersistedInit(t *testing.T) {
	var cfg SandboxConfig
	data := []byte(`{
		"name": "dev",
		"image": "alpine",
		"init": {
			"cmd": "/sbin/init",
			"args": ["--daemon"],
			"env": [["FOO", "BAR"], ["PATH", "/usr/bin:/bin"]]
		}
	}`)

	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if cfg.Init == nil {
		t.Fatal("Init = nil, want persisted init config")
	}
	if cfg.Init.Cmd != "/sbin/init" {
		t.Errorf("Init.Cmd = %q, want /sbin/init", cfg.Init.Cmd)
	}
	if !reflect.DeepEqual(cfg.Init.Args, []string{"--daemon"}) {
		t.Errorf("Init.Args = %v, want [--daemon]", cfg.Init.Args)
	}
	wantEnv := map[string]string{"FOO": "BAR", "PATH": "/usr/bin:/bin"}
	if !reflect.DeepEqual(cfg.Init.Env, wantEnv) {
		t.Errorf("Init.Env = %v, want %v", cfg.Init.Env, wantEnv)
	}
}

func TestSandboxConfigUnmarshalJSONIncludesRuntimeCommandTemplate(t *testing.T) {
	var cfg SandboxConfig
	data := []byte(`{
		"name": "worker",
		"image": "alpine",
		"runtime": {
			"workdir": "/app",
			"entrypoint": ["python", "-u"],
			"cmd": ["worker.py", "--once"]
		}
	}`)

	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("UnmarshalJSON: %v", err)
	}
	if cfg.Workdir != "/app" {
		t.Errorf("Workdir = %q, want /app", cfg.Workdir)
	}
	if !reflect.DeepEqual(cfg.Entrypoint, []string{"python", "-u"}) {
		t.Errorf("Entrypoint = %v", cfg.Entrypoint)
	}
	if !reflect.DeepEqual(cfg.Cmd, []string{"worker.py", "--once"}) {
		t.Errorf("Cmd = %v", cfg.Cmd)
	}
}

func TestWithLogLevelAndQuietLogs(t *testing.T) {
	o := SandboxConfig{}
	WithLogLevel(LogLevelDebug)(&o)
	WithQuietLogs()(&o)
	if o.LogLevel != LogLevelDebug || !o.QuietLogs {
		t.Errorf("got %q quiet=%v", o.LogLevel, o.QuietLogs)
	}
}

func TestWithScriptsMerge(t *testing.T) {
	o := SandboxConfig{}
	WithScripts(map[string]string{"build": "make", "test": "go test"})(&o)
	WithScripts(map[string]string{"test": "pytest", "lint": "ruff"})(&o)
	want := map[string]string{"build": "make", "test": "pytest", "lint": "ruff"}
	if !reflect.DeepEqual(o.Scripts, want) {
		t.Errorf("Scripts: got %v want %v", o.Scripts, want)
	}
}

func TestWithPullPolicy(t *testing.T) {
	o := SandboxConfig{}
	WithPullPolicy(PullPolicyAlways)(&o)
	if o.PullPolicy != PullPolicyAlways {
		t.Errorf("PullPolicy: got %q", o.PullPolicy)
	}
}

func TestWithMaxDurationAndIdleTimeout(t *testing.T) {
	o := SandboxConfig{}
	WithMaxDuration(90 * time.Second)(&o)
	WithIdleTimeout(30 * time.Second)(&o)
	if o.MaxDuration != 90*time.Second {
		t.Errorf("MaxDuration: got %v", o.MaxDuration)
	}
	if o.IdleTimeout != 30*time.Second {
		t.Errorf("IdleTimeout: got %v", o.IdleTimeout)
	}
}

func TestWithEphemeral(t *testing.T) {
	o := SandboxConfig{}
	WithEphemeral(true)(&o)
	if !o.Ephemeral {
		t.Error("Ephemeral: got false")
	}
}

func TestWithRegistryAuth(t *testing.T) {
	o := SandboxConfig{}
	WithRegistryAuth(RegistryAuth{Username: "u", Password: "p"})(&o)
	if o.RegistryAuth == nil || o.RegistryAuth.Username != "u" || o.RegistryAuth.Password != "p" {
		t.Errorf("RegistryAuth: got %+v", o.RegistryAuth)
	}
}

func TestWithRegistryAnonymous(t *testing.T) {
	o := SandboxConfig{}
	WithRegistryAuth(RegistryAuth{Username: "u", Password: "p"})(&o)
	WithRegistryAnonymous()(&o)
	if !o.registryAnonymous || o.RegistryAuth != nil {
		t.Errorf("anonymous registry selection: got %+v", o)
	}

	WithRegistryAuth(RegistryAuth{Username: "u", Password: "p"})(&o)
	if o.registryAnonymous || o.RegistryAuth == nil {
		t.Errorf("basic registry selection: got %+v", o)
	}
}

func TestWithRegistryInsecure(t *testing.T) {
	o := SandboxConfig{}
	WithRegistryInsecure()(&o)
	if !o.RegistryInsecure {
		t.Error("RegistryInsecure: got false")
	}
}

func TestWithRegistryCACerts(t *testing.T) {
	o := SandboxConfig{}
	first := []byte("-----BEGIN CERTIFICATE-----\nfirst\n")
	WithRegistryCACerts(first)(&o)
	WithRegistryCACerts([]byte("-----BEGIN CERTIFICATE-----\nsecond\n"))(&o)
	if len(o.RegistryCACerts) != 2 {
		t.Fatalf("RegistryCACerts: got %d bundles, want 2", len(o.RegistryCACerts))
	}
	if string(o.RegistryCACerts[0]) != "-----BEGIN CERTIFICATE-----\nfirst\n" {
		t.Errorf("RegistryCACerts[0]: got %q", o.RegistryCACerts[0])
	}
	if string(o.RegistryCACerts[1]) != "-----BEGIN CERTIFICATE-----\nsecond\n" {
		t.Errorf("RegistryCACerts[1]: got %q", o.RegistryCACerts[1])
	}
	// The option copies its input, so later caller mutations do not leak in.
	first[0] = 'X'
	if o.RegistryCACerts[0][0] != '-' {
		t.Errorf("RegistryCACerts[0] aliases the caller's slice: got %q", o.RegistryCACerts[0])
	}
}

func TestWithRegistryCACertsPath(t *testing.T) {
	o := SandboxConfig{}
	WithRegistryCACertsPath("/etc/ca/one.pem")(&o)
	WithRegistryCACertsPath("/etc/ca/two.pem")(&o)
	if len(o.RegistryCACertPaths) != 2 ||
		o.RegistryCACertPaths[0] != "/etc/ca/one.pem" ||
		o.RegistryCACertPaths[1] != "/etc/ca/two.pem" {
		t.Errorf("RegistryCACertPaths: got %v", o.RegistryCACertPaths)
	}
}

func TestWithPortsUDP(t *testing.T) {
	o := SandboxConfig{}
	WithPortsUDP(map[uint16]uint16{53: 53})(&o)
	if o.PortsUDP[53] != 53 {
		t.Errorf("PortsUDP[53]: got %d", o.PortsUDP[53])
	}
}

func TestMountFactoryKinds(t *testing.T) {
	cases := []struct {
		mount MountConfig
		kind  MountKind
	}{
		{Mount.Bind("/host", MountOptions{}), MountKindBind},
		{Mount.Named("vol", MountOptions{Readonly: true}), MountKindNamed},
		{Mount.Tmpfs(TmpfsOptions{SizeMiB: 128}), MountKindTmpfs},
		{Mount.Disk("/host/data.img", DiskOptions{Format: "raw", Fstype: "ext4"}), MountKindDisk},
	}
	for _, c := range cases {
		if c.mount.Kind() != c.kind {
			t.Errorf("Kind: got %d want %d", c.mount.Kind(), c.kind)
		}
	}
}

func TestMountReadonlyOption(t *testing.T) {
	m := Mount.Bind("/etc/hosts", MountOptions{Readonly: true, Noexec: true, Nosuid: true, Nodev: true})
	if !m.Readonly || !m.Noexec || !m.Nosuid || !m.Nodev {
		t.Error("Bind readonly/noexec/nosuid/nodev: want true")
	}
	tm := Mount.Tmpfs(TmpfsOptions{SizeMiB: 64, Readonly: true, Noexec: true, Nosuid: true, Nodev: true})
	if !tm.Readonly || !tm.Noexec || !tm.Nosuid || !tm.Nodev || tm.SizeMiB != 64 {
		t.Errorf("Tmpfs: got %+v", tm)
	}
	d := Mount.Disk("/host/img", DiskOptions{Readonly: true, Noexec: true, Nosuid: true, Nodev: true, Fstype: "xfs"})
	if !d.Readonly || !d.Noexec || !d.Nosuid || !d.Nodev || d.Fstype != "xfs" {
		t.Errorf("Disk: got %+v", d)
	}
}

func TestMountBindDefaultsLeavePoliciesEmpty(t *testing.T) {
	m := Mount.Bind("/host/data", MountOptions{})
	if m.StatVirtualization != "" {
		t.Errorf("StatVirtualization: want empty, got %q", m.StatVirtualization)
	}
	if m.HostPermissions != "" {
		t.Errorf("HostPermissions: want empty, got %q", m.HostPermissions)
	}
}

func TestMountBindPropagatesPolicies(t *testing.T) {
	m := Mount.Bind("/host/data", MountOptions{
		Readonly:           true,
		StatVirtualization: StatVirtualizationRelaxed,
		HostPermissions:    HostPermissionsMirror,
	})
	if m.StatVirtualization != StatVirtualizationRelaxed {
		t.Errorf("StatVirtualization: got %q, want relaxed", m.StatVirtualization)
	}
	if m.HostPermissions != HostPermissionsMirror {
		t.Errorf("HostPermissions: got %q, want mirror", m.HostPermissions)
	}
	if !m.Readonly {
		t.Error("Readonly: want true")
	}
}

func TestMountNamedPropagatesPolicies(t *testing.T) {
	m := Mount.Named("cache", MountOptions{
		StatVirtualization: StatVirtualizationOff,
	})
	if m.StatVirtualization != StatVirtualizationOff {
		t.Errorf("StatVirtualization: got %q, want off", m.StatVirtualization)
	}
	// Host permissions defaults to empty (i.e. runtime default Private).
	if m.HostPermissions != "" {
		t.Errorf("HostPermissions: want empty, got %q", m.HostPermissions)
	}
}

func TestStatVirtualizationConstants(t *testing.T) {
	cases := map[StatVirtualization]string{
		StatVirtualizationDefault: "",
		StatVirtualizationStrict:  "strict",
		StatVirtualizationRelaxed: "relaxed",
		StatVirtualizationOff:     "off",
	}
	for got, want := range cases {
		if string(got) != want {
			t.Errorf("StatVirtualization: got %q, want %q", got, want)
		}
	}
}

func TestHostPermissionsConstants(t *testing.T) {
	cases := map[HostPermissions]string{
		HostPermissionsDefault: "",
		HostPermissionsPrivate: "private",
		HostPermissionsMirror:  "mirror",
	}
	for got, want := range cases {
		if string(got) != want {
			t.Errorf("HostPermissions: got %q, want %q", got, want)
		}
	}
}

func TestWithVolumeLabelsMerge(t *testing.T) {
	o := VolumeConfig{}
	WithVolumeLabels(map[string]string{"a": "1"})(&o)
	WithVolumeLabels(map[string]string{"a": "2", "b": "3"})(&o)
	want := map[string]string{"a": "2", "b": "3"}
	if !reflect.DeepEqual(o.Labels, want) {
		t.Errorf("Labels: got %v want %v", o.Labels, want)
	}
}

func TestSecretEnvViolationAction(t *testing.T) {
	s := Secret.Env("TOK", "v", SecretEnvOptions{ViolationAction: ViolationActionBlockAndTerminate})
	if s.ViolationAction != ViolationActionBlockAndTerminate {
		t.Errorf("ViolationAction: got %q", s.ViolationAction)
	}
}

// SandboxConfig options compose correctly when applied in sequence.
func TestSandboxConfigCompose(t *testing.T) {
	o := SandboxConfig{}
	opts := []SandboxOption{
		WithImage("alpine:3.19"),
		WithMemory(256),
		WithCPUs(1),
		WithWorkdir("/home"),
		WithEnv(map[string]string{"DEBUG": "true"}),
	}
	for _, opt := range opts {
		opt(&o)
	}
	if o.Image != "alpine:3.19" {
		t.Errorf("Image: got %q", o.Image)
	}
	if o.MemoryMiB != 256 {
		t.Errorf("MemoryMiB: got %d", o.MemoryMiB)
	}
	if o.CPUs != 1 {
		t.Errorf("CPUs: got %d", o.CPUs)
	}
	if o.Workdir != "/home" {
		t.Errorf("Workdir: got %q", o.Workdir)
	}
	if o.Env["DEBUG"] != "true" {
		t.Errorf("Env[DEBUG]: got %q", o.Env["DEBUG"])
	}
}

func TestForkOptionsKeepBranchAliases(t *testing.T) {
	var canonical forkOptions
	var legacy forkOptions
	WithForkIntegrity()(&canonical)
	WithForkGuestFlush(GuestFlushRequired)(&canonical)
	WithBranchIntegrity()(&legacy)
	WithBranchGuestFlush(GuestFlushRequired)(&legacy)
	if !reflect.DeepEqual(canonical, legacy) {
		t.Fatalf("legacy options differ: %#v versus %#v", canonical, legacy)
	}
	// Deprecated option aliases remain assignable to the fork method types.
	var _ func(*Sandbox, context.Context, string, ...BranchOption) (*Sandbox, error) = (*Sandbox).Fork
	var _ func(*Sandbox, context.Context, []string, ...BranchOption) ([]BranchOutcome, error) = (*Sandbox).ForkMany
	if _, ok := reflect.TypeOf(RestoreConfig{}).FieldByName("Forked"); !ok {
		t.Fatal("restore lost the deprecated Forked field")
	}
}

func TestWithInterceptTLSPreservesNetworkWithoutMutatingInput(t *testing.T) {
	original := NetworkConfig{DefaultEgress: PolicyActionDeny, DenyDomains: []string{"blocked.example"}}
	var config SandboxConfig
	WithNetwork(&original)(&config)
	WithInterceptTLS()(&config)
	WithInterceptTLS()(&config)

	wire := buildFFINetwork(config.Network)
	if wire.TLS == nil || config.Network.DefaultEgress != PolicyActionDeny || !reflect.DeepEqual(config.Network.DenyDomains, original.DenyDomains) {
		t.Fatal("TLS shortcut lost network policy or did not enable interception")
	}
	if original.TLS != nil {
		t.Fatal("TLS shortcut mutated the caller's network configuration")
	}

	original.TLS = &TLSConfig{Bypass: []string{"pinned.example"}, CACert: "/test/ca.pem", CAKey: "/test/ca.key"}
	WithNetwork(&original)(&config)
	WithInterceptTLS()(&config)
	if !reflect.DeepEqual(buildFFINetwork(config.Network).TLS, buildFFINetwork(&original).TLS) {
		t.Fatal("TLS shortcut reset existing TLS settings")
	}

	WithNetwork(&NetworkConfig{})(&config)
	if buildFFINetwork(config.Network).TLS != nil {
		t.Fatal("later network configuration did not replace TLS settings")
	}
}

func TestNamedVolumeOptionsAtFFIBoundary(t *testing.T) {
	for _, opts := range []NamedVolumeOptions{
		{}, {Mode: NamedVolumeExisting}, {Mode: NamedVolumeCreate, Kind: VolumeKindDir},
		{Mode: NamedVolumeEnsureExists, Kind: VolumeKindDisk, SizeMiB: 128},
	} {
		mount := Mount.NamedWith("cache", MountOptions{}, opts)
		wire := buildFFICreateOptions(SandboxConfig{Volumes: map[string]MountConfig{"/data": mount}}).Volumes["/data"]
		if wire.NamedMode != string(opts.Mode) || wire.NamedKind != string(opts.Kind) || wire.SizeMiB != opts.SizeMiB {
			t.Fatalf("wrong named mount wire options for %+v: %+v", opts, wire)
		}
	}
}

func TestWithExecStdinBytesCopiesAndClearsPipe(t *testing.T) {
	input := []byte("hello")
	config := ExecConfig{StdinPipe: true}
	WithExecStdinBytes(input)(&config)
	if config.StdinPipe || string(config.StdinBytes) != "hello" {
		t.Fatalf("config = %#v", config)
	}
	input[0] = 'x'
	if config.StdinBytes[0] != 'h' {
		t.Fatal("input was not copied")
	}
}

func TestWithExecStdinBytesNilMeansExplicitEmpty(t *testing.T) {
	var config ExecConfig
	WithExecStdinBytes(nil)(&config)
	if config.StdinBytes == nil || len(config.StdinBytes) != 0 {
		t.Fatalf("StdinBytes = %#v", config.StdinBytes)
	}
}

func TestWithAttachRlimitsCopiesAndValidates(t *testing.T) {
	limits := []Rlimit{{Resource: RlimitNofile, Soft: 64, Hard: 128}}
	config := AttachConfig{}
	WithAttachRlimits(limits...)(&config)
	limits[0].Soft = 1
	if config.Rlimits[0].Soft != 64 {
		t.Fatal("limits were not copied")
	}
	bad := AttachConfig{Rlimits: []Rlimit{{Resource: RlimitNofile, Soft: 2, Hard: 1}}}
	if err := validateAttachConfig(bad); !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestWithExecRlimitsCopiesReplacesAndClears(t *testing.T) {
	input := []Rlimit{{Resource: RlimitNofile, Soft: 64, Hard: 128}}
	config := ExecConfig{}
	WithExecRlimits(input...)(&config)

	input[0].Soft = 1
	if len(config.Rlimits) != 1 || config.Rlimits[0].Soft != 64 {
		t.Fatalf("input was not copied: %#v", config.Rlimits)
	}

	WithExecRlimits(Rlimit{Resource: RlimitNproc, Soft: 8, Hard: 16})(&config)
	if len(config.Rlimits) != 1 || config.Rlimits[0].Resource != RlimitNproc {
		t.Fatalf("limits were not replaced: %#v", config.Rlimits)
	}

	WithExecRlimits()(&config)
	if config.Rlimits != nil {
		t.Fatalf("empty option did not clear: %#v", config.Rlimits)
	}
}

func TestFFIRlimitsNormalizesMixedCase(t *testing.T) {
	got := ffiRlimits([]Rlimit{{Resource: "Nofile", Soft: 1, Hard: 2}})
	if len(got) != 1 || got[0].Resource != "nofile" {
		t.Fatalf("ffiRlimits = %#v, want lowercase nofile", got)
	}
}

func TestAttachRlimitsMixedCaseNormalizeInWire(t *testing.T) {
	config := AttachConfig{}
	WithAttachRlimits(Rlimit{Resource: "Nofile", Soft: 64, Hard: 128})(&config)
	wire := ffiRlimits(config.Rlimits)
	if len(wire) != 1 || wire[0].Resource != "nofile" || wire[0].Soft != 64 {
		t.Fatalf("attach wire = %#v", wire)
	}
}

func TestWithSandboxRlimitsCopiesReplacesAndClears(t *testing.T) {
	input := []Rlimit{{Resource: RlimitCore, Soft: 0, Hard: 0}}
	config := SandboxConfig{}
	WithSandboxRlimits(input...)(&config)

	input[0].Hard = 1
	if len(config.Rlimits) != 1 || config.Rlimits[0].Hard != 0 {
		t.Fatalf("input was not copied: %#v", config.Rlimits)
	}

	WithSandboxRlimits(Rlimit{Resource: RlimitNofile, Soft: 4096, Hard: 4096})(&config)
	if len(config.Rlimits) != 1 || config.Rlimits[0].Resource != RlimitNofile {
		t.Fatalf("limits were not replaced: %#v", config.Rlimits)
	}

	WithSandboxRlimits()(&config)
	if config.Rlimits != nil {
		t.Fatalf("empty option did not clear: %#v", config.Rlimits)
	}
}
