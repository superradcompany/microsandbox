package microsandbox

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func marshalModifyRequest(t *testing.T, opts ModifyOptions) map[string]any {
	t.Helper()
	raw, err := buildModifyRequestJSON(opts)
	if err != nil {
		t.Fatalf("buildModifyRequestJSON: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func TestModifyRequestJSONEmptyOptions(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{})

	patch, ok := out["patch"].(map[string]any)
	if !ok {
		t.Fatalf("expected patch object; got %v", out)
	}
	if len(patch) != 0 {
		t.Fatalf("expected empty patch; got %v", patch)
	}
	if _, present := out["policy"]; present {
		t.Fatalf("expected policy omitted; got %v", out)
	}
	if _, present := out["dry_run"]; present {
		t.Fatalf("expected dry_run omitted; got %v", out)
	}
}

func TestModifyRequestJSONFullOptions(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{
		CPUs:            2,
		MaxCPUs:         8,
		MemoryMiB:       1024,
		MaxMemoryMiB:    4096,
		RootDiskSizeMiB: 8192,
		Env:             map[string]string{"B": "2", "A": "1"},
		EnvRemove:       []string{"OLD"},
		Labels:          map[string]string{"tier": "gold", "app": "api"},
		LabelsRemove:    []string{"stale"},
		Workdir:         "/srv",
		Policy:          ModificationPolicyRestart,
		DryRun:          true,
	})

	if out["policy"] != "restart" {
		t.Fatalf("policy = %v", out["policy"])
	}
	if out["dry_run"] != true {
		t.Fatalf("dry_run = %v", out["dry_run"])
	}

	patch := out["patch"].(map[string]any)
	if patch["cpus"] != float64(2) || patch["max_cpus"] != float64(8) {
		t.Fatalf("cpus fields = %v / %v", patch["cpus"], patch["max_cpus"])
	}
	if patch["memory_mib"] != float64(1024) || patch["max_memory_mib"] != float64(4096) {
		t.Fatalf("memory fields = %v / %v", patch["memory_mib"], patch["max_memory_mib"])
	}
	if patch["root_disk_size_mib"] != float64(8192) {
		t.Fatalf("root_disk_size_mib = %v", patch["root_disk_size_mib"])
	}
	if patch["workdir"] != "/srv" {
		t.Fatalf("workdir = %v", patch["workdir"])
	}

	// Env and labels are emitted in sorted key order.
	env := patch["env"].([]any)
	if len(env) != 2 {
		t.Fatalf("env = %v", env)
	}
	first := env[0].(map[string]any)
	if first["key"] != "A" || first["value"] != "1" {
		t.Fatalf("env[0] = %v", first)
	}
	labels := patch["labels"].([]any)
	if len(labels) != 2 {
		t.Fatalf("labels = %v", labels)
	}
	firstLabel := labels[0].([]any)
	if firstLabel[0] != "app" || firstLabel[1] != "api" {
		t.Fatalf("labels[0] = %v", firstLabel)
	}

	envRemove := patch["env_remove"].([]any)
	if len(envRemove) != 1 || envRemove[0] != "OLD" {
		t.Fatalf("env_remove = %v", envRemove)
	}
	labelsRemove := patch["labels_remove"].([]any)
	if len(labelsRemove) != 1 || labelsRemove[0] != "stale" {
		t.Fatalf("labels_remove = %v", labelsRemove)
	}
}

func TestModifyRequestJSONSecretSources(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{
		Secrets: map[string]SecretModifySpec{
			// Deliberately unsorted; entries must serialize in name order.
			"STRIPE_KEY": {Value: "sk_test_123"},
			"API_KEY": {
				Env:          "HOST_API_KEY",
				Placeholder:  "$API_KEY",
				AllowedHosts: []string{"api.example.com"},
			},
			"DB_PASS": {Store: "vault://prod/db"},
		},
		SecretsRemove: []string{"OLD"},
	})

	patch := out["patch"].(map[string]any)
	secrets := patch["secrets"].([]any)
	if len(secrets) != 3 {
		t.Fatalf("expected 3 secrets; got %d", len(secrets))
	}

	// Env-sourced entry, first in sorted order.
	apiKey := secrets[0].(map[string]any)
	if apiKey["name"] != "API_KEY" {
		t.Fatalf("secrets[0] name = %v", apiKey["name"])
	}
	source := apiKey["source"].(map[string]any)
	if source["kind"] != "env" || source["var"] != "HOST_API_KEY" {
		t.Fatalf("env source = %v", source)
	}
	if _, present := source["reference"]; present {
		t.Fatalf("env source must omit reference; got %v", source)
	}
	if apiKey["placeholder"] != "$API_KEY" {
		t.Fatalf("placeholder = %v", apiKey["placeholder"])
	}
	hosts := apiKey["allowed_hosts"].([]any)
	if len(hosts) != 1 || hosts[0] != "api.example.com" {
		t.Fatalf("allowed_hosts = %v", hosts)
	}
	if _, present := apiKey["value"]; present {
		t.Fatalf("empty value must be omitted from the wire")
	}

	// Store-sourced entry.
	dbPass := secrets[1].(map[string]any)
	if dbPass["name"] != "DB_PASS" {
		t.Fatalf("secrets[1] name = %v", dbPass["name"])
	}
	source = dbPass["source"].(map[string]any)
	if source["kind"] != "store" || source["reference"] != "vault://prod/db" {
		t.Fatalf("store source = %v", source)
	}
	if _, present := source["var"]; present {
		t.Fatalf("store source must omit var; got %v", source)
	}

	// Value-sourced entry: value serializes as a plain string, no source.
	stripe := secrets[2].(map[string]any)
	if stripe["name"] != "STRIPE_KEY" {
		t.Fatalf("secrets[2] name = %v", stripe["name"])
	}
	if _, present := stripe["source"]; present {
		t.Fatalf("value-sourced entry must omit source")
	}
	if stripe["value"] != "sk_test_123" {
		t.Fatalf("value field mismatch")
	}

	remove := patch["secrets_remove"].([]any)
	if len(remove) != 1 || remove[0] != "OLD" {
		t.Fatalf("secrets_remove = %v", remove)
	}
}

// Repeated removals reach the native patch as given, so the Rust planner
// refuses them; configured secrets are keyed by name, one spec each.
func TestModifyRequestJSONSecretNamesAreNotDeduped(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{
		Secrets: map[string]SecretModifySpec{
			"DB_PASS": {},
			"API_KEY": {},
		},
		SecretsRemove: []string{"OLD", "OLD"},
	})

	patch := out["patch"].(map[string]any)
	secrets := patch["secrets"].([]any)
	if len(secrets) != 2 {
		t.Fatalf("expected 2 secrets; got %d", len(secrets))
	}
	for i, name := range []string{"API_KEY", "DB_PASS"} {
		if got := secrets[i].(map[string]any)["name"]; got != name {
			t.Fatalf("secrets[%d] name = %v; want %s", i, got, name)
		}
	}
	remove := patch["secrets_remove"].([]any)
	if len(remove) != 2 || remove[0] != "OLD" || remove[1] != "OLD" {
		t.Fatalf("secrets_remove = %v", remove)
	}
}

func TestModifyRequestJSONSecretMutualExclusion(t *testing.T) {
	for _, spec := range []SecretModifySpec{
		{Env: "HOST_VAR", Value: "sk_test_123"},
		{Value: "sk_test_123", Store: "vault://ref"},
		{Env: "HOST_VAR", Store: "vault://ref"},
		{Env: "HOST_VAR", Value: "sk_test_123", Store: "vault://ref"},
	} {
		_, err := buildModifyRequestJSON(ModifyOptions{
			Secrets: map[string]SecretModifySpec{"STRIPE_KEY": spec},
		})
		if err == nil {
			t.Fatalf("expected mutual-exclusion error")
		}
		if !strings.Contains(err.Error(), `secret "STRIPE_KEY"`) {
			t.Fatalf("error must name the secret; got %v", err)
		}
		// The raw secret material must never leak into error messages.
		if strings.Contains(err.Error(), "sk_test_123") {
			t.Fatalf("error message leaks the secret value")
		}
	}
}

func TestParseModificationPlan(t *testing.T) {
	raw := `{
		"sandbox": "api",
		"status": "running",
		"applied": false,
		"policy": "no_restart",
		"changes": [
			{
				"kind": "config",
				"field": "cpus",
				"change": "updated",
				"before": "2",
				"after": "4",
				"disposition": "live"
			},
			{
				"kind": "secret",
				"field": "secret",
				"name": "API_KEY",
				"change": "rotated",
				"before_ref": "$API_KEY",
				"after_ref": "$API_KEY",
				"disposition": "requires restart",
				"allow_hosts": ["api.example.com"]
			}
		],
		"conflicts": [{"field": "memory", "message": "memory must be greater than 0"}],
		"warnings": []
	}`

	plan, err := parseModificationPlan(raw)
	if err != nil {
		t.Fatalf("parseModificationPlan: %v", err)
	}
	if plan.Sandbox != "api" || plan.Status != "running" || plan.Applied {
		t.Fatalf("plan header = %+v", plan)
	}
	if plan.Policy != ModificationPolicyNoRestart {
		t.Fatalf("policy = %q", plan.Policy)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("changes = %+v", plan.Changes)
	}

	config := plan.Changes[0]
	if config.Kind != "config" || config.Field != "cpus" || config.Change != "updated" {
		t.Fatalf("config change = %+v", config)
	}
	if config.Before == nil || *config.Before != "2" || config.After == nil || *config.After != "4" {
		t.Fatalf("config before/after = %+v", config)
	}
	if config.Disposition != "live" {
		t.Fatalf("config disposition = %q", config.Disposition)
	}

	secret := plan.Changes[1]
	if secret.Kind != "secret" || secret.Name != "API_KEY" || secret.Change != "rotated" {
		t.Fatalf("secret change = %+v", secret)
	}
	if len(secret.AllowHosts) != 1 || secret.AllowHosts[0] != "api.example.com" {
		t.Fatalf("secret allow_hosts = %+v", secret.AllowHosts)
	}

	if len(plan.Conflicts) != 1 || plan.Conflicts[0].Field != "memory" {
		t.Fatalf("conflicts = %+v", plan.Conflicts)
	}
	if len(plan.ResizeStatus) != 0 {
		t.Fatalf("resize status = %+v", plan.ResizeStatus)
	}
}

func TestParseResizeStatus(t *testing.T) {
	raw := `[{"resource":"cpus","requested":"4","actual":"2","enforced":"4","state":"converging"},` +
		`{"resource":"memory","requested":"8 GiB","actual":"8 GiB","enforced":"8 GiB","state":"applied"}]`
	status, err := parseResizeStatus(raw)
	if err != nil {
		t.Fatalf("parseResizeStatus: %v", err)
	}
	if len(status) != 2 || status[0].Resource != "cpus" || status[0].State != "converging" ||
		status[1].Resource != "memory" || status[1].State != "applied" {
		t.Fatalf("unexpected status: %+v", status)
	}
	empty, err := parseResizeStatus("[]")
	if err != nil || len(empty) != 0 {
		t.Fatalf("expected empty status, got %+v, %v", empty, err)
	}
	if _, err := parseResizeStatus(""); err == nil {
		t.Fatal("expected parse error for an empty response")
	}
}

func TestResizeTimeoutMillis(t *testing.T) {
	if got := resizeTimeoutMillis(0); got != 0 {
		t.Fatalf("zero timeout must check once, got %d", got)
	}
	if got := resizeTimeoutMillis(-time.Second); got != 0 {
		t.Fatalf("negative timeout must check once, got %d", got)
	}
	if got := resizeTimeoutMillis(500 * time.Microsecond); got != 1 {
		t.Fatalf("sub-millisecond timeout must round up to 1, got %d", got)
	}
	if got := resizeTimeoutMillis(1500 * time.Millisecond); got != 1500 {
		t.Fatalf("got %d", got)
	}
	if got := resizeTimeoutMillis(time.Duration(math.MaxInt64)); got == ffi.ResizeWaitUnbounded {
		t.Fatal("a finite timeout must not become unbounded")
	}
}

func TestModifyRequestJSONMounts(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{
		Mounts: map[string]MountConfig{
			// Entries serialize in guest-path order.
			"/tmp/scratch": Mount.Tmpfs(TmpfsOptions{SizeMiB: 64, Noexec: true}),
			"/data":        Mount.Named("shared", MountOptions{Readonly: true}),
			"/code": Mount.Bind("/srv/code", MountOptions{
				StatVirtualization: StatVirtualizationRelaxed,
				Owner:              &MountOwner{UID: 1000, GID: 1000},
				QuotaMiB:           512,
			}),
			"/disk": {Disk: "/srv/data.qcow2", Fstype: "ext4"},
		},
		MountsRemove: []string{"/old"},
	})

	patch := out["patch"].(map[string]any)
	mounts := patch["mounts"].([]any)
	if len(mounts) != 4 {
		t.Fatalf("expected 4 mounts; got %d", len(mounts))
	}
	want := []string{"/code", "/data", "/disk", "/tmp/scratch"}
	for i, guest := range want {
		if got := mounts[i].(map[string]any)["guest"]; got != guest {
			t.Fatalf("mounts[%d] guest = %v; want %s", i, got, guest)
		}
	}

	bind := mounts[0].(map[string]any)
	options := bind["options"].(map[string]any)
	if bind["type"] != "Bind" || bind["host"] != "/srv/code" || bind["quota_mib"] != float64(512) ||
		bind["stat_virtualization"] != "relaxed" || options["override_uid"] != float64(1000) {
		t.Fatalf("bind mount = %v", bind)
	}
	named := mounts[1].(map[string]any)
	if named["type"] != "Named" || named["name"] != "shared" ||
		named["options"].(map[string]any)["readonly"] != true {
		t.Fatalf("named mount = %v", named)
	}
	disk := mounts[2].(map[string]any)
	if disk["type"] != "DiskImage" || disk["format"] != "Qcow2" || disk["fstype"] != "ext4" {
		t.Fatalf("disk mount = %v", disk)
	}
	tmpfs := mounts[3].(map[string]any)
	if tmpfs["type"] != "Tmpfs" || tmpfs["size_mib"] != float64(64) ||
		tmpfs["options"].(map[string]any)["noexec"] != true {
		t.Fatalf("tmpfs mount = %v", tmpfs)
	}

	removals := patch["mounts_remove"].([]any)
	if len(removals) != 1 || removals[0] != "/old" {
		t.Fatalf("mounts_remove = %v", removals)
	}
}

func TestModifyRequestJSONOmitsEmptyMounts(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{Mounts: map[string]MountConfig{}})
	patch := out["patch"].(map[string]any)
	for _, key := range []string{"mounts", "mounts_remove"} {
		if _, present := patch[key]; present {
			t.Fatalf("expected %s omitted; got %v", key, patch)
		}
	}
}

func TestModifyRequestRejectsEmptyOrAmbiguousSources(t *testing.T) {
	for _, tc := range []struct {
		mount MountConfig
		want  string
	}{
		{Mount.Bind("", MountOptions{}), "bind host path is empty"},
		{Mount.Named("", MountOptions{}), "named volume name is empty"},
		{Mount.Disk("", DiskOptions{}), "disk image path is empty"},
		{MountConfig{Bind: "/host", Named: "volume"}, "exactly one source"},
	} {
		_, err := buildModifyRequestJSON(ModifyOptions{Mounts: map[string]MountConfig{"/data": tc.mount}})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %q for %+v; got %v", tc.want, tc.mount, err)
		}
	}
}

func TestModifyRequestRejectsOwnedMount(t *testing.T) {
	for _, options := range []OwnedVolumeOptions{
		{},
		{QuotaMiB: 64},
		{Kind: VolumeKindDisk, SizeMiB: 64},
	} {
		_, err := buildModifyRequestJSON(ModifyOptions{
			Mounts: map[string]MountConfig{"/scratch": Mount.Owned(options)},
		})
		if err == nil || !strings.Contains(err.Error(), `"/scratch": owned volumes are created with the sandbox`) {
			t.Fatalf("expected owned mount rejection for %+v; got %v", options, err)
		}
	}
}

func TestCheckModifyMountsSkipsTheProbeWithoutMounts(t *testing.T) {
	// A nil probe panics if called, so this also shows it is never consulted.
	if err := checkModifyMounts(ModifyOptions{Env: map[string]string{"A": "1"}}, nil); err != nil {
		t.Fatalf("ordinary modify refused: %v", err)
	}
}

func TestModifyRequestDiskFormatInference(t *testing.T) {
	cases := []struct{ host, format, want string }{
		{"/srv/a.qcow2", "", "Qcow2"},
		{"/srv/a.vmdk", "", "Vmdk"},
		{"/srv/a.img", "", "Raw"},
		{"/srv/a", "", "Raw"},
		// Extension matching is case-sensitive, as in the core builder.
		{"/srv/a.QCOW2", "", "Raw"},
		// A bare dotfile has no extension.
		{"/srv/.qcow2", "", "Raw"},
		{"/srv/a.img", "qcow2", "Qcow2"},
		{"/srv/a.qcow2", "raw", "Raw"},
	}
	for _, c := range cases {
		got, err := diskImageFormat(c.format, c.host)
		if err != nil || got != c.want {
			t.Errorf("diskImageFormat(%q, %q) = %q, %v; want %q", c.format, c.host, got, err, c.want)
		}
	}
}

func TestModifyRequestRejectsUnknownDiskFormat(t *testing.T) {
	for _, format := range []string{"QCOW2", "iso"} {
		_, err := buildModifyRequestJSON(ModifyOptions{
			Mounts: map[string]MountConfig{"/disk": Mount.Disk("/srv/a.img", DiskOptions{Format: format})},
		})
		if err == nil || !strings.Contains(err.Error(), "/disk") ||
			!strings.Contains(err.Error(), "unknown disk image format: "+format) {
			t.Fatalf("format %q: expected a rejection naming /disk; got %v", format, err)
		}
	}
}

func TestModifyRequestRejectsOptionsThatDoNotFitTheMountKind(t *testing.T) {
	cases := map[string]MountConfig{
		"bind size":    {kind: MountKindBind, Bind: "/srv", SizeMiB: 64},
		"bind format":  {kind: MountKindBind, Bind: "/srv", Format: "raw"},
		"named fstype": {kind: MountKindNamed, Named: "v", Fstype: "ext4"},
		"tmpfs stat":   {kind: MountKindTmpfs, Tmpfs: true, StatVirtualization: StatVirtualizationRelaxed},
		"tmpfs perms":  {kind: MountKindTmpfs, Tmpfs: true, HostPermissions: HostPermissionsMirror},
		"tmpfs owner":  {kind: MountKindTmpfs, Tmpfs: true, Owner: &MountOwner{UID: 1, GID: 1}},
		"tmpfs quota":  {kind: MountKindTmpfs, Tmpfs: true, QuotaMiB: 64},
		"disk quota":   {kind: MountKindDisk, Disk: "/srv/a.img", QuotaMiB: 64},
		"disk stat":    {kind: MountKindDisk, Disk: "/srv/a.img", StatVirtualization: StatVirtualizationOff},
	}
	for name, mount := range cases {
		_, err := buildModifyRequestJSON(ModifyOptions{Mounts: map[string]MountConfig{"/m": mount}})
		if err == nil || !strings.Contains(err.Error(), `"/m"`) {
			t.Errorf("%s: expected a rejection naming /m; got %v", name, err)
		}
	}
}

func TestModifyRequestAcceptsOnlyPlainNamedMounts(t *testing.T) {
	plain := map[string]MountConfig{
		"factory":       Mount.Named("v", MountOptions{}),
		"existing":      Mount.NamedWith("v", MountOptions{}, NamedVolumeOptions{Mode: "existing", Kind: "dir"}),
		"ensure-exists": Mount.NamedWith("v", MountOptions{}, NamedVolumeOptions{Mode: "ensure-exists"}),
	}
	configured := map[string]MountConfig{
		"create": Mount.NamedWith("v", MountOptions{}, NamedVolumeOptions{Mode: "create"}),
		"disk":   Mount.NamedWith("v", MountOptions{}, NamedVolumeOptions{Kind: "disk", SizeMiB: 64}),
		"quota":  Mount.NamedWith("v", MountOptions{}, NamedVolumeOptions{QuotaMiB: 64}),
	}

	for name, mount := range plain {
		_, err := buildModifyRequestJSON(ModifyOptions{Mounts: map[string]MountConfig{"/m": mount}})

		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, mount := range configured {
		_, err := buildModifyRequestJSON(ModifyOptions{Mounts: map[string]MountConfig{"/m": mount}})

		if err == nil || !strings.Contains(err.Error(), "modify does not create or configure named volumes") {
			t.Errorf("%s: expected a refusal; got %v", name, err)
		}
	}
	for _, test := range []struct {
		options NamedVolumeOptions
		message string
	}{
		{NamedVolumeOptions{Mode: "unknown"}, "invalid named volume mode"},
		{NamedVolumeOptions{Kind: "raw"}, "invalid named volume kind"},
	} {
		mount := Mount.NamedWith("v", MountOptions{}, test.options)
		_, err := buildModifyRequestJSON(ModifyOptions{Mounts: map[string]MountConfig{"/m": mount}})
		if err == nil || !strings.Contains(err.Error(), test.message) {
			t.Errorf("expected %q for %+v; got %v", test.message, test.options, err)
		}
	}
}

func TestCheckModifyMountsRefusesAnOlderNativeLibrary(t *testing.T) {
	modifyMountsSupported := func() (bool, error) { return false, nil }

	mount := map[string]MountConfig{"/scratch": Mount.Tmpfs(TmpfsOptions{SizeMiB: 64})}
	for _, opts := range []ModifyOptions{
		{Mounts: mount},
		{MountsRemove: []string{"/old"}},
		{Env: map[string]string{"A": "1"}, Mounts: mount},
	} {
		err := checkModifyMounts(opts, modifyMountsSupported)
		if err == nil || !strings.Contains(err.Error(), "does not support modifying mounts") {
			t.Fatalf("expected an older-library refusal for %+v; got %v", opts, err)
		}
	}

	modifyMountsSupported = func() (bool, error) { return true, nil }
	if err := checkModifyMounts(ModifyOptions{Mounts: mount}, modifyMountsSupported); err != nil {
		t.Fatalf("supported library refused: %v", err)
	}
}

func TestModifyPortWireDefaultsAndExplicitRemoval(t *testing.T) {
	out := marshalModifyRequest(t, ModifyOptions{
		Ports:       []PortBinding{{HostPort: 8080, GuestPort: 80}},
		PortsRemove: []PortEndpoint{{Bind: "::1", HostPort: 5353, Protocol: PortProtocolUDP}},
	})
	patch := out["patch"].(map[string]any)
	port := patch["ports"].([]any)[0].(map[string]any)
	if port["host_bind"] != "127.0.0.1" || port["protocol"] != "tcp" || port["guest_port"] != float64(80) {
		t.Fatalf("unexpected port wire mapping: %v", port)
	}
	removal := patch["ports_remove"].([]any)[0].(map[string]any)
	if removal["host_bind"] != "::1" || removal["protocol"] != "udp" || removal["host_port"] != float64(5353) {
		t.Fatalf("unexpected removal: %v", removal)
	}
	if _, present := removal["guest_port"]; present {
		t.Fatal("removal must not include a guest destination")
	}
}

func TestModifyNetworkReplacementCannotSilentlyChangeOtherSettings(t *testing.T) {
	for _, policy := range []*NetworkConfig{
		{},
		{DenyDomains: []string{}, DenyDomainSuffixes: []string{}, NAT64Prefixes: []string{},
			PortBindings: []PortBinding{}, Ports: map[uint16]uint16{}},
	} {
		out := marshalModifyRequest(t, ModifyOptions{Network: &NetworkModification{Replace: policy}})
		network := out["network"].(map[string]any)
		replacement := network["replace"].(map[string]any)
		if replacement["default_egress"] != "deny" || replacement["default_ingress"] != "allow" {
			t.Fatalf("replacement must use the same defaults as creation: %v", replacement)
		}
	}
	_, err := buildModifyRequestJSON(ModifyOptions{Network: &NetworkModification{
		Replace: &NetworkConfig{DisableStrict: true},
	}})
	if err == nil {
		t.Fatal("non-policy settings must not be silently ignored by a policy replacement")
	}
}

func TestModifyRuleReplacementPreservesEmptyAndOmitted(t *testing.T) {
	for _, rules := range [][]PolicyRule{nil, {}} {
		out := marshalModifyRequest(t, ModifyOptions{Network: &NetworkModification{RulesReplace: rules}})
		network := out["network"].(map[string]any)
		value, present := network["rules_replace"]
		if present != (rules != nil) {
			t.Fatalf("rules_replace presence = %v for %v", present, rules)
		}
		if present && len(value.([]any)) != 0 {
			t.Fatalf("expected explicit empty rules, got %v", value)
		}
		for _, key := range []string{"replace", "default_egress", "default_ingress"} {
			if _, present := network[key]; present {
				t.Fatalf("unexpected %s", key)
			}
		}
	}
}

func TestModifyNetworkSettingsPreserveClearsAndEmptyLists(t *testing.T) {
	timeout := uint64(7000)
	disabled := false
	action := ViolationActionDefault
	out := marshalModifyRequest(t, ModifyOptions{Network: &NetworkModification{
		Enabled:                &disabled,
		SecretViolationAction:  &action,
		DNS:                    &DNSModification{QueryTimeoutMs: &timeout},
		PortsReplace:           []PortBinding{},
		ClearMaxTCPConnections: true,
	}})
	network := out["network"].(map[string]any)
	if network["secret_violation_action"] != "block-and-log" {
		t.Fatalf("default action was not resolved: %v", network)
	}
	if network["enabled"] != false {
		t.Fatalf("false was lost: %v", network)
	}
	if value, exists := network["max_tcp_connections"]; !exists || value != nil {
		t.Fatalf("clear was lost: %v", network)
	}
	if _, exists := network["max_udp_connections"]; exists {
		t.Fatalf("omission was lost: %v", network)
	}
	if ports, ok := network["ports_replace"].([]any); !ok || len(ports) != 0 {
		t.Fatalf("empty replacement was lost: %v", network)
	}
	dns := network["dns"].(map[string]any)
	if len(dns) != 1 || dns["query_timeout_ms"] != float64(7000) {
		t.Fatalf("nested omission was lost: %v", dns)
	}
}

func secretWire(t *testing.T, spec SecretModifySpec) map[string]any {
	t.Helper()
	out := marshalModifyRequest(t, ModifyOptions{
		Secrets: map[string]SecretModifySpec{"API_KEY": spec},
	})
	return out["patch"].(map[string]any)["secrets"].([]any)[0].(map[string]any)
}

func TestModifyRequestJSONSecretPolicyFields(t *testing.T) {
	headers := false
	requireTLS := false
	entry := secretWire(t, SecretModifySpec{
		Substitution: &SecretSubstitution{
			Headers:      &headers,
			HeaderFields: []string{"authorization"},
			Query:        true,
			Body:         true,
		},
		AllowPlaceholderFor: []string{"echo.example.com"},
		ViolationAction:     ViolationActionBlockAndTerminate,
		RequireTLSIdentity:  &requireTLS,
	})

	sub := entry["substitution"].(map[string]any)
	if sub["headers"] != false || sub["query"] != true || sub["body"] != true {
		t.Fatalf("substitution = %v", sub)
	}
	fields := sub["header_fields"].([]any)
	if len(fields) != 1 || fields[0] != "authorization" {
		t.Fatalf("header_fields = %v", sub["header_fields"])
	}
	passthrough := entry["passthrough_hosts"].([]any)
	if len(passthrough) != 1 || passthrough[0] != "echo.example.com" {
		t.Fatalf("passthrough_hosts = %v", entry["passthrough_hosts"])
	}
	if _, present := entry["allow_placeholder_for"]; present {
		t.Fatalf("AllowPlaceholderFor must be sent as passthrough_hosts; got %v", entry)
	}
	if entry["violation_action"] != "block-and-terminate" {
		t.Fatalf("violation_action = %v", entry["violation_action"])
	}
	if value, present := entry["require_tls_identity"]; !present || value != false {
		t.Fatalf("require_tls_identity false must be sent; got %v", entry)
	}
}

func TestModifyRequestJSONSecretPolicyOmitted(t *testing.T) {
	entry := secretWire(t, SecretModifySpec{AllowedHosts: []string{"api.example.com"}})
	for _, key := range []string{"substitution", "passthrough_hosts", "violation_action", "require_tls_identity"} {
		if _, present := entry[key]; present {
			t.Fatalf("%s must be omitted when unset; got %v", key, entry)
		}
	}
}

func TestModifyRequestJSONSubstitutionDefaults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fields []string
	}{
		{"nil HeaderFields", nil},
		{"empty HeaderFields", []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := buildModifyRequestJSON(ModifyOptions{
				Secrets: map[string]SecretModifySpec{
					"API_KEY": {Substitution: &SecretSubstitution{HeaderFields: tc.fields, Query: true}},
				},
			})
			if err != nil {
				t.Fatalf("buildModifyRequestJSON: %v", err)
			}
			want := `"substitution":{"headers":true,"header_fields":[],"query":true,"body":false}`
			if !strings.Contains(raw, want) {
				t.Fatalf("expected %s in %s", want, raw)
			}
		})
	}
}

func TestModifyRequestJSONSecretViolationActionSnakeCase(t *testing.T) {
	raw, err := buildModifyRequestJSON(ModifyOptions{
		Secrets: map[string]SecretModifySpec{
			"STRIPE_KEY": {ViolationAction: "block_and_terminate"},
		},
	})
	if err != nil {
		t.Fatalf("buildModifyRequestJSON: %v", err)
	}
	if want := `"violation_action":"block_and_terminate"`; !strings.Contains(raw, want) {
		t.Fatalf("expected %s in %s", want, raw)
	}
}

func TestModifyRequestJSONSecretViolationActionInvalid(t *testing.T) {
	_, err := buildModifyRequestJSON(ModifyOptions{
		Secrets: map[string]SecretModifySpec{
			"STRIPE_KEY": {Value: "sk_test_123", ViolationAction: "explode"},
		},
	})
	if err == nil {
		t.Fatalf("expected unknown ViolationAction to be rejected")
	}
	if !strings.Contains(err.Error(), `secret "STRIPE_KEY"`) || !strings.Contains(err.Error(), "ViolationAction") {
		t.Fatalf("error must name the secret and the field; got %v", err)
	}
	if strings.Contains(err.Error(), "sk_test_123") {
		t.Fatalf("error message leaks the secret value")
	}
}

func TestSecretPolicyRequested(t *testing.T) {
	requireTLS := true
	for _, tc := range []struct {
		name string
		spec SecretModifySpec
		want bool
	}{
		{"material and hosts only", SecretModifySpec{Env: "HOST_VAR", Placeholder: "$K", AllowedHosts: []string{"a.example.com"}}, false},
		{"Substitution", SecretModifySpec{Substitution: &SecretSubstitution{}}, true},
		{"AllowPlaceholderFor", SecretModifySpec{AllowPlaceholderFor: []string{"a.example.com"}}, true},
		{"ViolationAction", SecretModifySpec{ViolationAction: ViolationActionBlock}, true},
		{"RequireTLSIdentity", SecretModifySpec{RequireTLSIdentity: &requireTLS}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := ModifyOptions{Secrets: map[string]SecretModifySpec{
				"PLAIN":   {Value: "v"},
				"API_KEY": tc.spec,
			}}
			if got := secretPolicyRequested(opts); got != tc.want {
				t.Fatalf("secretPolicyRequested = %v, want %v", got, tc.want)
			}
		})
	}
	if secretPolicyRequested(ModifyOptions{}) {
		t.Fatalf("secretPolicyRequested must be false without secrets")
	}
}

func TestAnchorModifyMountsCapturesLocalHostPathsOnly(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absolute := filepath.Join(cwd, "abs")
	opts := ModifyOptions{Mounts: map[string]MountConfig{
		"/data": {Bind: "rel/data"},
		"/disk": {Disk: "rel/disk.raw"},
		"/abs":  {Bind: absolute},
	}}

	local, err := anchorModifyMounts(opts, ContextLocal)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := anchorModifyMounts(opts, ContextRemote)
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"/data": filepath.Join(cwd, "rel/data"),
		"/disk": filepath.Join(cwd, "rel/disk.raw"),
		"/abs":  absolute,
	}
	for guest, path := range want {
		mount := local.Mounts[guest]
		if got := mount.Bind + mount.Disk; got != path {
			t.Errorf("local %s: got %q, want %q", guest, got, path)
		}
	}
	if remote.Mounts["/data"].Bind != "rel/data" || remote.Mounts["/disk"].Disk != "rel/disk.raw" {
		t.Errorf("remote paths changed: %+v", remote.Mounts)
	}
	if opts.Mounts["/data"].Bind != "rel/data" {
		t.Errorf("caller's options were modified: %+v", opts.Mounts)
	}
}

func TestAnchorModifyNetworkTLSCapturesLocalHostPathsOnly(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absolute := filepath.Join(cwd, "already-abs.pem")
	certPath := "certs/ca.pem"
	keyPath := "certs/ca.key"
	opts := ModifyOptions{
		Network: &NetworkModification{
			TLS: &TLSModification{
				UpstreamCACert: []string{"certs/upstream.pem", absolute},
				ScopedUpstreamCACert: []ScopedUpstreamCACert{
					{Pattern: "*.example.com", Path: "certs/scoped.pem"},
				},
				InterceptCA: &InterceptCAModification{
					CertPath: &certPath,
					KeyPath:  &keyPath,
				},
			},
		},
	}

	local, err := anchorModifyNetworkTLS(opts, ContextLocal)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := anchorModifyNetworkTLS(opts, ContextRemote)
	if err != nil {
		t.Fatal(err)
	}

	gotTLS := local.Network.TLS
	if got := gotTLS.UpstreamCACert[0]; got != filepath.Join(cwd, "certs/upstream.pem") {
		t.Errorf("local upstream CA[0]: got %q, want %q", got, filepath.Join(cwd, "certs/upstream.pem"))
	}
	if got := gotTLS.UpstreamCACert[1]; got != absolute {
		t.Errorf("local upstream CA[1]: got %q, want %q", got, absolute)
	}
	if got := gotTLS.ScopedUpstreamCACert[0].Path; got != filepath.Join(cwd, "certs/scoped.pem") {
		t.Errorf("local scoped CA: got %q, want %q", got, filepath.Join(cwd, "certs/scoped.pem"))
	}
	if got := *gotTLS.InterceptCA.CertPath; got != filepath.Join(cwd, "certs/ca.pem") {
		t.Errorf("local intercept CA cert: got %q, want %q", got, filepath.Join(cwd, "certs/ca.pem"))
	}
	if got := *gotTLS.InterceptCA.KeyPath; got != filepath.Join(cwd, "certs/ca.key") {
		t.Errorf("local intercept CA key: got %q, want %q", got, filepath.Join(cwd, "certs/ca.key"))
	}

	if remote.Network.TLS.UpstreamCACert[0] != "certs/upstream.pem" ||
		remote.Network.TLS.ScopedUpstreamCACert[0].Path != "certs/scoped.pem" ||
		*remote.Network.TLS.InterceptCA.CertPath != "certs/ca.pem" ||
		*remote.Network.TLS.InterceptCA.KeyPath != "certs/ca.key" {
		t.Errorf("remote TLS paths changed: %+v", remote.Network.TLS)
	}
	if opts.Network.TLS.UpstreamCACert[0] != "certs/upstream.pem" ||
		opts.Network.TLS.ScopedUpstreamCACert[0].Path != "certs/scoped.pem" ||
		*opts.Network.TLS.InterceptCA.CertPath != "certs/ca.pem" ||
		*opts.Network.TLS.InterceptCA.KeyPath != "certs/ca.key" {
		t.Errorf("caller's TLS options were modified: %+v", opts.Network.TLS)
	}
}

type stubModifyCapabilityChecker struct {
	networkErr error
	portErr    error
	secretErr  error
}

func (c stubModifyCapabilityChecker) RequireNetworkModification() error      { return c.networkErr }
func (c stubModifyCapabilityChecker) RequirePortModification() error         { return c.portErr }
func (c stubModifyCapabilityChecker) RequireSecretPolicyModification() error { return c.secretErr }

func TestModifyCapabilitiesUseSelectedLibrary(t *testing.T) {
	capable := stubModifyCapabilityChecker{}
	older := stubModifyCapabilityChecker{
		networkErr: fmt.Errorf("network modification requires an updated native library"),
		portErr:    fmt.Errorf("published-port modification requires an updated native library"),
		secretErr:  fmt.Errorf("secret policy modification requires an updated native library"),
	}

	netOpts := ModifyOptions{Network: &NetworkModification{}}
	if err := requireModifyCapabilities(netOpts, capable); err != nil {
		t.Fatalf("capable library rejected network modify: %v", err)
	}
	if err := requireModifyCapabilities(netOpts, older); err == nil || !strings.Contains(err.Error(), "network modification") {
		t.Fatalf("older library accepted network modify: %v", err)
	}
	if _, err := trackedModifyRequest(netOpts, capable); err != nil {
		t.Fatalf("capable library rejected tracked network modify: %v", err)
	}
	if _, err := trackedModifyRequest(netOpts, older); err == nil || !strings.Contains(err.Error(), "network modification") {
		t.Fatalf("older library accepted tracked network modify: %v", err)
	}

	portOpts := ModifyOptions{Ports: []PortBinding{{HostPort: 8080, GuestPort: 80}}}
	if err := requireModifyCapabilities(portOpts, capable); err != nil {
		t.Fatalf("capable library rejected port modify: %v", err)
	}
	if err := requireModifyCapabilities(portOpts, older); err == nil || !strings.Contains(err.Error(), "published-port") {
		t.Fatalf("older library accepted port modify: %v", err)
	}
}

func TestSharedNetworkModifyFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "packages", "protocol-fixtures", "network-modify-v1.json"))
	if err != nil {
		t.Fatalf("read shared network-modify fixture: %v", err)
	}
	var fixture struct {
		SchemaVersion int                        `json:"schema_version"`
		Cases         map[string]json.RawMessage `json:"cases"`
		ValueFreePlan json.RawMessage            `json:"value_free_plan"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if fixture.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version %d", fixture.SchemaVersion)
	}

	plan, err := parseModificationPlan(string(fixture.ValueFreePlan))
	if err != nil {
		t.Fatalf("parse value_free_plan: %v", err)
	}
	if plan.Sandbox != "demo" || !plan.Applied || len(plan.Changes) != 3 {
		t.Fatalf("unexpected parsed plan: %+v", plan)
	}
	if plan.Changes[0].Field != "network.strict" || plan.Changes[0].Disposition != ModificationDispositionLive {
		t.Fatalf("unexpected first change: %+v", plan.Changes[0])
	}
	if plan.Changes[1].Disposition != ModificationDispositionRequiresRestart {
		t.Fatalf("unexpected second change: %+v", plan.Changes[1])
	}
	if plan.Changes[2].Kind != PlannedChangeKindSecret || plan.Changes[2].Name != "API_KEY" {
		t.Fatalf("unexpected secret change: %+v", plan.Changes[2])
	}

	assertFixtureCase := func(name string, opts ModifyOptions) {
		t.Helper()
		got := marshalModifyRequest(t, opts)
		var expected struct {
			Network map[string]any `json:"network"`
		}
		if err := json.Unmarshal(fixture.Cases[name], &expected); err != nil {
			t.Fatalf("unmarshal case %s: %v", name, err)
		}
		if !reflect.DeepEqual(got["network"], expected.Network) {
			t.Fatalf("%s mismatch:\n got: %#v\nwant: %#v", name, got["network"], expected.Network)
		}
	}

	assertFixtureCase("omitted_fields", ModifyOptions{Network: &NetworkModification{}})

	assertFixtureCase("explicit_clears", ModifyOptions{
		Network: &NetworkModification{
			ClearMaxTCPConnections:        true,
			ClearMaxInboundTCPConnections: true,
			ClearMaxUDPConnections:        true,
			ClearTCPAcceptQueueSize:       true,
			ClearOutboundProxy:            true,
			HTTP:                          &HTTPModification{ClearDenyMessage: true},
			TLS: &TLSModification{
				InterceptCA: &InterceptCAModification{
					ClearCertPath: true,
					ClearKeyPath:  true,
				},
			},
		},
	})

	// empty_replacements: Go's CustomNetworkPolicy omits empty rules (Rust defaults omitted rules to []).
	emptyReplacements := marshalModifyRequest(t, ModifyOptions{
		Network: &NetworkModification{
			Replace: &NetworkConfig{
				Rules:          []PolicyRule{},
				DefaultEgress:  PolicyActionDeny,
				DefaultIngress: PolicyActionDeny,
			},
			PortsReplace: []PortBinding{},
		},
	})
	var expectedEmptyReplacements struct {
		Network map[string]any `json:"network"`
	}
	if err := json.Unmarshal(fixture.Cases["empty_replacements"], &expectedEmptyReplacements); err != nil {
		t.Fatalf("unmarshal case empty_replacements: %v", err)
	}
	gotEmptyNet := emptyReplacements["network"].(map[string]any)
	if !reflect.DeepEqual(gotEmptyNet["ports_replace"], expectedEmptyReplacements.Network["ports_replace"]) {
		t.Fatalf("empty_replacements ports_replace mismatch:\n got: %#v\nwant: %#v",
			gotEmptyNet["ports_replace"], expectedEmptyReplacements.Network["ports_replace"])
	}
	gotReplace := gotEmptyNet["replace"].(map[string]any)
	wantReplace := expectedEmptyReplacements.Network["replace"].(map[string]any)
	if gotReplace["default_egress"] != wantReplace["default_egress"] ||
		gotReplace["default_ingress"] != wantReplace["default_ingress"] {
		t.Fatalf("empty_replacements replace defaults mismatch:\n got: %#v\nwant: %#v", gotReplace, wantReplace)
	}
	if rules, ok := gotReplace["rules"]; ok && len(rules.([]any)) != 0 {
		t.Fatalf("empty_replacements replace rules must be empty, got %#v", rules)
	}

	assertFixtureCase("empty_rules_replace", ModifyOptions{
		Network: &NetworkModification{RulesReplace: []PolicyRule{}},
	})

	boolPtr := func(v bool) *bool { return &v }
	u64Ptr := func(v uint64) *uint64 { return &v }
	u32Ptr := func(v uint32) *uint32 { return &v }
	strPtr := func(v string) *string { return &v }
	denyJSON := HTTPDenyResponseJSON
	blockAndLog := ViolationActionBlockAndLog

	assertFixtureCase("tls_settings", ModifyOptions{
		Network: &NetworkModification{
			TLS: &TLSModification{
				Enabled:              boolPtr(true),
				InterceptedPorts:     []uint16{443, 8443},
				Bypass:               []string{"internal.local"},
				VerifyUpstream:       boolPtr(true),
				BlockQUICOnIntercept: boolPtr(true),
				UpstreamCACert:       []string{"/etc/ssl/custom.pem"},
				ScopedUpstreamCACert: []ScopedUpstreamCACert{
					{Pattern: "*.internal", Path: "/etc/ssl/internal.pem"},
				},
				ScopedVerifyUpstream: []ScopedVerifyUpstream{
					{Pattern: "selfsigned.local", Verify: false},
				},
				InterceptCA: &InterceptCAModification{
					CertPath: strPtr("/etc/ssl/ca.pem"),
					KeyPath:  strPtr("/etc/ssl/ca.key"),
				},
				Cache: &CertCacheModification{
					Capacity:      u64Ptr(128),
					ValidityHours: u64Ptr(24),
				},
			},
			TrustHostCAs: boolPtr(true),
		},
	})

	assertFixtureCase("connection_limits_and_security", ModifyOptions{
		Network: &NetworkModification{
			DNS: &DNSModification{
				Nameservers:      []string{"1.1.1.1:53"},
				RebindProtection: boolPtr(true),
				QueryTimeoutMs:   u64Ptr(2500),
			},
			HTTP: &HTTPModification{
				DenyResponse:       boolPtr(true),
				DenyResponseFormat: &denyJSON,
				DenyMessage:        strPtr("blocked"),
			},
			Strict:                   boolPtr(true),
			MaxTCPConnections:        u64Ptr(128),
			MaxInboundTCPConnections: u64Ptr(32),
			MaxUDPConnections:        u64Ptr(64),
			TCPAcceptQueueSize:       u32Ptr(256),
			NAT64Prefixes:            []string{"64:ff9b::/96"},
			SecretViolationAction:    &blockAndLog,
		},
	})
}
