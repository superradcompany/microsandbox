package microsandbox

// Sandbox modification.
//
// Modify funnels through the Rust core's canonical patch/plan contract: the
// options below serialize into a SandboxModificationPatch, the core plans or
// applies it, and the returned plan JSON decodes into SandboxModificationPlan.

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// ResourceConvergenceState identifies the observed progress of an accepted resource resize.
type ResourceConvergenceState string

const (
	ResourceConvergenceStateAccepted     ResourceConvergenceState = "accepted"
	ResourceConvergenceStateConverging   ResourceConvergenceState = "converging"
	ResourceConvergenceStateApplied      ResourceConvergenceState = "applied"
	ResourceConvergenceStateGuestRefused ResourceConvergenceState = "guest-refused"
	ResourceConvergenceStateFailed       ResourceConvergenceState = "failed"
)

// ResourceKind identifies the resource whose live resize is being observed.
type ResourceKind string

const (
	ResourceCPUs   ResourceKind = "cpus"
	ResourceMemory ResourceKind = "memory"
)

// PlannedChangeKind identifies the discriminator of a planned modification.
type PlannedChangeKind string

const (
	PlannedChangeKindConfig PlannedChangeKind = "config"
	PlannedChangeKindSecret PlannedChangeKind = "secret"
)

// ModificationDisposition describes when a planned modification can take effect.
type ModificationDisposition string

const (
	ModificationDispositionLive            ModificationDisposition = "live"
	ModificationDispositionNextStart       ModificationDisposition = "next start"
	ModificationDispositionRequiresRestart ModificationDisposition = "requires restart"
	ModificationDispositionUnsupported     ModificationDisposition = "unsupported"
)

// ModificationPolicy selects how a modification is planned or applied.
type ModificationPolicy string

const (
	// ModificationPolicyNoRestart applies only changes that can complete
	// without restarting the running sandbox. This is the default.
	ModificationPolicyNoRestart ModificationPolicy = "no_restart"

	// ModificationPolicyNextStart persists the desired config for the next
	// start and leaves any running VM unchanged.
	ModificationPolicyNextStart ModificationPolicy = "next_start"

	// ModificationPolicyRestart persists the patch and restarts the sandbox
	// if restart-required changes are present.
	ModificationPolicyRestart ModificationPolicy = "restart"
)

// ModifyOptions describes a requested sandbox modification. Zero-valued
// fields are left unchanged (0 is not a valid CPU, memory, or disk size).
type ModifyOptions struct {
	// Network updates the sandbox's networking settings. The plan reports which changes apply live.
	Network *NetworkModification

	// CPUs sets the desired effective vCPU count.
	CPUs uint8

	// MaxCPUs sets the desired boot-time maximum possible vCPU count.
	MaxCPUs uint8

	// MemoryMiB sets the desired effective guest memory in MiB.
	MemoryMiB uint32

	// MaxMemoryMiB sets the desired boot-time maximum hotpluggable memory in MiB.
	MaxMemoryMiB uint32

	// RootDiskSizeMiB sets the desired root disk size in MiB. Managed and flat
	// disks are grow-only.
	RootDiskSizeMiB uint32

	// Env sets environment variables for future execs.
	Env map[string]string

	// EnvRemove removes environment variable keys.
	EnvRemove []string

	// Labels sets sandbox labels.
	Labels map[string]string

	// LabelsRemove removes label keys.
	LabelsRemove []string

	// Workdir sets the working directory for future execs.
	Workdir string

	// Secrets sets desired secret specs, keyed by secret name. The core
	// planner diffs each spec against the existing config to infer what
	// changes; omitting a name never means removal (see SecretsRemove).
	Secrets map[string]SecretModifySpec

	// SecretsRemove removes secrets by name.
	SecretsRemove []string

	// Mounts adds mounts, keyed by guest path. A mount at a guest path that
	// already has one replaces it. Named volumes must already exist, and
	// owned mounts cannot be added. Mount changes take effect on the next
	// start.
	Mounts map[string]MountConfig

	// MountsRemove removes mounts by guest path. Takes effect on the next
	// start.
	MountsRemove []string

	// Ports adds or updates mappings without changing other host endpoints.
	Ports []PortBinding

	// PortsRemove removes published host endpoints.
	PortsRemove []PortEndpoint

	// Policy selects the apply policy. Defaults to ModificationPolicyNoRestart.
	Policy ModificationPolicy

	// DryRun computes the plan without applying anything.
	DryRun bool
}

// PortEndpoint identifies a published host listener. Bind defaults to loopback;
// Protocol defaults to TCP.
type PortEndpoint struct {
	Bind     string
	HostPort uint16
	Protocol PortProtocol
}

// SecretModifySpec describes the desired state for one secret in a
// modification. Env, Value, and Store are mutually exclusive ways to provide
// the secret material; setting more than one is rejected before the request
// crosses into the core.
//
// Zero-valued fields keep the stored setting.
type SecretModifySpec struct {
	// Env resolves the value from a host environment variable at apply time.
	Env string

	// Value supplies the raw secret material directly, for callers that hold
	// only a value (e.g. from their own vault).
	Value string

	// Store resolves the value from a host-side secret store reference.
	Store string

	// Placeholder sets the guest-visible placeholder/reference explicitly.
	Placeholder string

	// AllowedHosts sets the desired allowed host patterns. Empty leaves an
	// existing secret's hosts unchanged; a new secret needs at least one.
	AllowedHosts []string

	// Substitution replaces the secret's whole substitution rule.
	Substitution *SecretSubstitution

	// AllowPlaceholderFor sets the hosts that may receive the unchanged placeholder.
	AllowPlaceholderFor []string

	// ViolationAction sets this secret's blocking action.
	ViolationAction ViolationAction

	// RequireTLSIdentity sets whether substitution requires verified TLS identity.
	RequireTLSIdentity *bool
}

// SandboxModificationPlan is the dry-run or apply plan returned by Modify.
type SandboxModificationPlan struct {
	// Sandbox being modified.
	Sandbox string `json:"sandbox"`

	// Status used for classification ("running", "stopped", ...).
	Status string `json:"status"`

	// Applied reports whether the changes were applied.
	Applied bool `json:"applied"`

	// Policy used to produce the plan.
	Policy ModificationPolicy `json:"policy"`

	// Changes planned by the core.
	Changes []PlannedChange `json:"changes"`

	// Conflicts that must be resolved before the patch can apply.
	Conflicts []ModificationConflict `json:"conflicts"`

	// Warnings about the patch or current runtime capabilities.
	Warnings []ModificationWarning `json:"warnings"`

	// ResizeStatus reports live resource resize outcomes after apply.
	ResizeStatus []ResourceResizeStatus `json:"resize_status,omitempty"`
}

// PlannedChange is one planned modification entry. Kind is "config" or
// "secret"; secret entries carry Name/BeforeRef/AfterRef/AllowHosts while
// config entries carry Before/After. Disposition is "live", "next start",
// "requires restart", or "unsupported".
type PlannedChange struct {
	Kind        PlannedChangeKind       `json:"kind"`
	Field       string                  `json:"field"`
	Name        string                  `json:"name,omitempty"`
	Change      string                  `json:"change"`
	Before      *string                 `json:"before,omitempty"`
	After       *string                 `json:"after,omitempty"`
	BeforeRef   *string                 `json:"before_ref,omitempty"`
	AfterRef    *string                 `json:"after_ref,omitempty"`
	Disposition ModificationDisposition `json:"disposition"`
	AllowHosts  []string                `json:"allow_hosts,omitempty"`
	Reason      *string                 `json:"reason,omitempty"`
}

// ModificationConflict blocks applying a modification.
type ModificationConflict struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ModificationWarning is a non-fatal warning emitted while planning.
type ModificationWarning struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ResourceResizeStatus reports runtime convergence for a live resize.
type ResourceResizeStatus struct {
	Resource  ResourceKind             `json:"resource"`
	Requested string                   `json:"requested"`
	Actual    string                   `json:"actual"`
	Enforced  string                   `json:"enforced"`
	State     ResourceConvergenceState `json:"state"`
}

// Modify plans or applies a sandbox modification on this live sandbox.
// With DryRun the plan is computed without applying anything.
func (s *Sandbox) Modify(ctx context.Context, opts ModifyOptions) (*SandboxModificationPlan, error) {
	opts, err := s.prepareModifyMounts(opts)
	if err != nil {
		return nil, err
	}
	if err := requireModifyCapabilities(opts, s.inner.Library()); err != nil {
		return nil, err
	}
	payload, err := buildModifyRequestJSON(opts)
	if err != nil {
		return nil, err
	}
	out, err := s.inner.Modify(ctx, payload)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return parseModificationPlan(out)
}

// ResizeStatus reads the current live CPU and memory resize status. It returns
// an error when the sandbox is not running.
func (s *Sandbox) ResizeStatus(ctx context.Context) ([]ResourceResizeStatus, error) {
	out, err := s.inner.ResizeStatus(ctx)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return parseResizeStatus(out)
}

// WaitUntilResized waits for the initially selected resize operations to be confirmed.
// It returns an error when the sandbox is not running. There is no
// built-in deadline and it keeps polling while a guest never converges;
// cancel ctx or use WaitUntilResizedWithTimeout to bound it.
func (s *Sandbox) WaitUntilResized(ctx context.Context) ([]ResourceResizeStatus, error) {
	out, err := s.inner.WaitUntilResized(ctx, ffi.ResizeWaitUnbounded)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return parseResizeStatus(out)
}

// WaitUntilResizedWithTimeout waits for live resizes to settle within
// timeout. A zero or negative timeout checks once. It returns an error
// when the sandbox is not running. Expiry returns a nil list and a
// *ResizeTimeoutError of kind ErrResizeTimeout whose Status holds the last
// observed status, empty when no read completed before the deadline.
func (s *Sandbox) WaitUntilResizedWithTimeout(ctx context.Context, timeout time.Duration) ([]ResourceResizeStatus, error) {
	out, err := s.inner.WaitUntilResized(ctx, resizeTimeoutMillis(timeout))
	if err != nil {
		return nil, wrapFFI(err)
	}
	return parseResizeStatus(out)
}

type modifyCapabilityChecker interface {
	RequireNetworkModification() error
	RequirePortModification() error
	RequireSecretPolicyModification() error
}

// requireModifyCapabilities rejects options that an older native library
// would accept but not apply, checking the sandbox's selected library rather
// than the process-wide default.
func requireModifyCapabilities(opts ModifyOptions, lib modifyCapabilityChecker) error {
	if opts.Network != nil {
		if err := lib.RequireNetworkModification(); err != nil {
			return err
		}
	}
	if len(opts.Ports) > 0 || len(opts.PortsRemove) > 0 {
		if err := lib.RequirePortModification(); err != nil {
			return err
		}
	}
	if secretPolicyRequested(opts) {
		if err := lib.RequireSecretPolicyModification(); err != nil {
			return err
		}
	}
	return nil
}

// secretPolicyRequested reports whether any secret spec sets a policy field.
func secretPolicyRequested(opts ModifyOptions) bool {
	for _, spec := range opts.Secrets {
		if spec.Substitution != nil ||
			len(spec.AllowPlaceholderFor) > 0 ||
			spec.ViolationAction != ViolationActionDefault ||
			spec.RequireTLSIdentity != nil {
			return true
		}
	}
	return false
}

// modifyEnvVar mirrors the core EnvVar serde shape.
type modifyEnvVar struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// modifyPort carries a mapping or a host endpoint in the core wire format.
type modifyPort struct {
	HostBind  string       `json:"host_bind"`
	HostPort  uint16       `json:"host_port"`
	GuestPort uint16       `json:"guest_port,omitempty"`
	Protocol  PortProtocol `json:"protocol"`
}

// modifyPatch mirrors the core SandboxModificationPatch serde shape.
type modifyPatch struct {
	Ports           []modifyPort   `json:"ports,omitempty"`
	PortsRemove     []modifyPort   `json:"ports_remove,omitempty"`
	CPUs            *uint8         `json:"cpus,omitempty"`
	MaxCPUs         *uint8         `json:"max_cpus,omitempty"`
	MemoryMiB       *uint32        `json:"memory_mib,omitempty"`
	MaxMemoryMiB    *uint32        `json:"max_memory_mib,omitempty"`
	RootDiskSizeMiB *uint32        `json:"root_disk_size_mib,omitempty"`
	Env             []modifyEnvVar `json:"env,omitempty"`
	EnvRemove       []string       `json:"env_remove,omitempty"`
	Labels          [][2]string    `json:"labels,omitempty"`
	LabelsRemove    []string       `json:"labels_remove,omitempty"`
	Workdir         *string        `json:"workdir,omitempty"`
	Secrets         []modifySecret `json:"secrets,omitempty"`
	SecretsRemove   []string       `json:"secrets_remove,omitempty"`
	Mounts          []modifyMount  `json:"mounts,omitempty"`
	MountsRemove    []string       `json:"mounts_remove,omitempty"`
}

// modifyMount mirrors the core VolumeMount serde shape, tagged on "type"
// ("Bind", "Named", "Tmpfs", or "DiskImage"), not the flat create-time spec.
type modifyMount struct {
	Type               string             `json:"type"`
	Host               string             `json:"host,omitempty"`
	Name               string             `json:"name,omitempty"`
	Guest              string             `json:"guest"`
	Format             string             `json:"format,omitempty"`
	Fstype             string             `json:"fstype,omitempty"`
	SizeMiB            uint32             `json:"size_mib,omitempty"`
	QuotaMiB           uint32             `json:"quota_mib,omitempty"`
	StatVirtualization string             `json:"stat_virtualization,omitempty"`
	HostPermissions    string             `json:"host_permissions,omitempty"`
	Options            modifyMountOptions `json:"options"`
}

// modifyMountOptions mirrors the core MountOptions serde shape.
type modifyMountOptions struct {
	Readonly    bool    `json:"readonly"`
	Noexec      bool    `json:"noexec"`
	Nosuid      bool    `json:"nosuid"`
	Nodev       bool    `json:"nodev"`
	OverrideUID *uint32 `json:"override_uid,omitempty"`
	OverrideGID *uint32 `json:"override_gid,omitempty"`
}

// modifySecret mirrors the core SecretModificationPatch serde shape. Value is
// the only field that may carry raw secret material; it is omitted when empty
// and must never be echoed into errors or debug output.
type modifySecret struct {
	Name               string              `json:"name"`
	Source             *modifySecretSource `json:"source,omitempty"`
	Value              string              `json:"value,omitempty"`
	Placeholder        *string             `json:"placeholder,omitempty"`
	AllowedHosts       []string            `json:"allowed_hosts,omitempty"`
	Substitution       *modifySubstitution `json:"substitution,omitempty"`
	PassthroughHosts   []string            `json:"passthrough_hosts,omitempty"`
	ViolationAction    ViolationAction     `json:"violation_action,omitempty"`
	RequireTLSIdentity *bool               `json:"require_tls_identity,omitempty"`
}

// modifySubstitution mirrors the core SecretSubstitution serde shape. Every
// field is always sent; header_fields must be a list, since the core rejects
// null.
type modifySubstitution struct {
	Headers      bool     `json:"headers"`
	HeaderFields []string `json:"header_fields"`
	Query        bool     `json:"query"`
	Body         bool     `json:"body"`
}

// modifySecretSource mirrors the core SecretSource serde shape (internally
// tagged on "kind": {"kind":"env","var":...} or {"kind":"store","reference":...}).
type modifySecretSource struct {
	Kind      string `json:"kind"`
	Var       string `json:"var,omitempty"`
	Reference string `json:"reference,omitempty"`
}

type modifyRequest struct {
	Network *modifyNetwork `json:"network,omitempty"`
	Patch   modifyPatch    `json:"patch"`
	Policy  string         `json:"policy,omitempty"`
	DryRun  bool           `json:"dry_run,omitempty"`
}

// buildModifyRequestJSON serializes ModifyOptions into the FFI wire shape.
// Map entries are emitted in sorted key order so identical options always
// produce identical requests (and plan ordering).
func buildModifyRequestJSON(opts ModifyOptions) (string, error) {
	network, err := buildModifyNetwork(opts.Network)
	if err != nil {
		return "", err
	}
	patch := modifyPatch{
		EnvRemove:     opts.EnvRemove,
		LabelsRemove:  opts.LabelsRemove,
		SecretsRemove: opts.SecretsRemove,
	}
	for _, port := range opts.Ports {
		patch.Ports = append(patch.Ports, portForModify(port.Bind, port.HostPort, port.GuestPort, port.Protocol))
	}
	for _, port := range opts.PortsRemove {
		patch.PortsRemove = append(patch.PortsRemove, portForModify(port.Bind, port.HostPort, 0, port.Protocol))
	}
	if opts.CPUs > 0 {
		patch.CPUs = &opts.CPUs
	}
	if opts.MaxCPUs > 0 {
		patch.MaxCPUs = &opts.MaxCPUs
	}
	if opts.MemoryMiB > 0 {
		patch.MemoryMiB = &opts.MemoryMiB
	}
	if opts.MaxMemoryMiB > 0 {
		patch.MaxMemoryMiB = &opts.MaxMemoryMiB
	}
	if opts.RootDiskSizeMiB > 0 {
		patch.RootDiskSizeMiB = &opts.RootDiskSizeMiB
	}
	for _, key := range sortedKeys(opts.Env) {
		patch.Env = append(patch.Env, modifyEnvVar{Key: key, Value: opts.Env[key]})
	}
	for _, key := range sortedKeys(opts.Labels) {
		patch.Labels = append(patch.Labels, [2]string{key, opts.Labels[key]})
	}
	if opts.Workdir != "" {
		patch.Workdir = &opts.Workdir
	}
	for _, name := range sortedKeys(opts.Secrets) {
		entry, err := buildModifySecret(name, opts.Secrets[name])
		if err != nil {
			return "", err
		}
		patch.Secrets = append(patch.Secrets, entry)
	}
	patch.MountsRemove = opts.MountsRemove
	for _, guest := range sortedKeys(opts.Mounts) {
		entry, err := buildModifyMount(guest, opts.Mounts[guest])
		if err != nil {
			return "", err
		}
		patch.Mounts = append(patch.Mounts, entry)
	}

	raw, err := json.Marshal(modifyRequest{
		Network: network,
		Patch:   patch,
		Policy:  string(opts.Policy),
		DryRun:  opts.DryRun,
	})
	if err != nil {
		return "", fmt.Errorf("marshal modify request: %w", err)
	}
	return string(raw), nil
}

// buildModifySecret converts one SecretModifySpec into the wire shape,
// rejecting specs that set more than one of Env/Value/Store or an unknown
// ViolationAction. Error messages name only the offending fields, never the
// secret material itself.
func buildModifySecret(name string, spec SecretModifySpec) (modifySecret, error) {
	set := make([]string, 0, 3)
	if spec.Env != "" {
		set = append(set, "Env")
	}
	if spec.Value != "" {
		set = append(set, "Value")
	}
	if spec.Store != "" {
		set = append(set, "Store")
	}
	if len(set) > 1 {
		return modifySecret{}, fmt.Errorf(
			"secret %q: %s are mutually exclusive; set at most one",
			name, strings.Join(set, " and "),
		)
	}
	// The snake_case spellings match create and decode as core serde aliases.
	switch spec.ViolationAction {
	case ViolationActionDefault, ViolationActionBlock, ViolationActionBlockAndLog, ViolationActionBlockAndTerminate,
		"block_and_log", "block_and_terminate":
	default:
		return modifySecret{}, fmt.Errorf(
			"secret %q: ViolationAction must be %q, %q, or %q",
			name, ViolationActionBlock, ViolationActionBlockAndLog, ViolationActionBlockAndTerminate,
		)
	}

	entry := modifySecret{
		Name:               name,
		Value:              spec.Value,
		AllowedHosts:       spec.AllowedHosts,
		PassthroughHosts:   spec.AllowPlaceholderFor,
		ViolationAction:    spec.ViolationAction,
		RequireTLSIdentity: spec.RequireTLSIdentity,
	}
	switch {
	case spec.Env != "":
		entry.Source = &modifySecretSource{Kind: "env", Var: spec.Env}
	case spec.Store != "":
		entry.Source = &modifySecretSource{Kind: "store", Reference: spec.Store}
	}
	if spec.Placeholder != "" {
		placeholder := spec.Placeholder
		entry.Placeholder = &placeholder
	}
	if sub := spec.Substitution; sub != nil {
		entry.Substitution = &modifySubstitution{
			Headers:      sub.Headers == nil || *sub.Headers,
			HeaderFields: append([]string{}, sub.HeaderFields...),
			Query:        sub.Query,
			Body:         sub.Body,
		}
	}
	return entry, nil
}

// buildModifyMount converts one MountConfig into the core VolumeMount shape.
// Modify never provisions volumes, so a named mount that carries creation
// settings is refused rather than silently losing them.
func buildModifyMount(guest string, mount MountConfig) (modifyMount, error) {
	kind, err := modifyMountKind(mount)
	if err != nil {
		return modifyMount{}, fmt.Errorf("mount %q: %w", guest, err)
	}

	entry := modifyMount{
		Guest: guest,
		Options: modifyMountOptions{
			Readonly: mount.Readonly,
			Noexec:   mount.Noexec,
			Nosuid:   mount.Nosuid,
			Nodev:    mount.Nodev,
		},
	}
	if mount.Owner != nil {
		uid, gid := mount.Owner.UID, mount.Owner.GID
		entry.Options.OverrideUID, entry.Options.OverrideGID = &uid, &gid
	}

	switch kind {
	case MountKindBind:
		entry.Type, entry.Host, entry.QuotaMiB = "Bind", mount.Bind, mount.QuotaMiB
		entry.StatVirtualization = string(mount.StatVirtualization)
		entry.HostPermissions = string(mount.HostPermissions)
	case MountKindNamed:
		if err := validateNamedModifyMount(guest, mount); err != nil {
			return modifyMount{}, err
		}
		entry.Type, entry.Name = "Named", mount.Named
		entry.StatVirtualization = string(mount.StatVirtualization)
		entry.HostPermissions = string(mount.HostPermissions)
	case MountKindTmpfs:
		entry.Type, entry.SizeMiB = "Tmpfs", mount.SizeMiB
	case MountKindDisk:
		entry.Type, entry.Host, entry.Fstype = "DiskImage", mount.Disk, mount.Fstype
		format, err := diskImageFormat(mount.Format, mount.Disk)
		if err != nil {
			return modifyMount{}, fmt.Errorf("mount %q: %w", guest, err)
		}
		entry.Format = format
	case MountKindOwned:
		return modifyMount{}, fmt.Errorf("mount %q: owned volumes are created with the sandbox", guest)
	default:
		return modifyMount{}, fmt.Errorf("mount %q: modify supports bind, named, tmpfs, and disk mounts", guest)
	}

	if bad := inapplicableMountOptions(mount, kind); len(bad) > 0 {
		return modifyMount{}, fmt.Errorf("mount %q: %s not valid for this kind of mount", guest, strings.Join(bad, ", "))
	}
	return entry, nil
}

// modifyMountKind accepts the same mount source fields used by create.
func modifyMountKind(mount MountConfig) (MountKind, error) {
	sources := []struct {
		kind MountKind
		set  bool
	}{
		{MountKindBind, mount.Bind != ""},
		{MountKindNamed, mount.Named != ""},
		{MountKindTmpfs, mount.Tmpfs},
		{MountKindDisk, mount.Disk != ""},
		{MountKindOwned, mount.Owned != ""},
	}

	var kind MountKind
	for _, source := range sources {
		if !source.set {
			continue
		}
		if kind != 0 || (mount.Kind() != 0 && mount.Kind() != source.kind) {
			return 0, fmt.Errorf("mount must specify exactly one source")
		}
		kind = source.kind
	}
	if kind == 0 {
		switch mount.Kind() {
		case MountKindBind:
			return 0, fmt.Errorf("bind host path is empty")
		case MountKindNamed:
			return 0, fmt.Errorf("named volume name is empty")
		case MountKindDisk:
			return 0, fmt.Errorf("disk image path is empty")
		case MountKindOwned:
			return MountKindOwned, nil
		default:
			return 0, fmt.Errorf("mount must specify exactly one source")
		}
	}
	return kind, nil
}

// validateNamedModifyMount accepts the mode and kind spellings the native
// library accepts, then refuses any that would create or configure the volume.
func validateNamedModifyMount(guest string, mount MountConfig) error {
	switch mount.NamedMode {
	case "", NamedVolumeExisting, NamedVolumeEnsureExists, "ensure_exists", NamedVolumeCreate:
	default:
		return fmt.Errorf("mount %q: invalid named volume mode %q", guest, mount.NamedMode)
	}
	switch mount.NamedKind {
	case "", VolumeKindDir, "directory", VolumeKindDisk:
	default:
		return fmt.Errorf("mount %q: invalid named volume kind %q", guest, mount.NamedKind)
	}

	configures := mount.NamedMode == NamedVolumeCreate || mount.NamedKind == VolumeKindDisk ||
		mount.SizeMiB != 0 || mount.QuotaMiB != 0
	if configures {
		return fmt.Errorf("mount %q: modify does not create or configure named volumes; create the volume first", guest)
	}
	return nil
}

// inapplicableMountOptions lists settings unsupported by the mount kind.
func inapplicableMountOptions(mount MountConfig, kind MountKind) []string {
	virtiofs := kind == MountKindBind || kind == MountKindNamed
	var bad []string
	add := func(set bool, name string) {
		if set {
			bad = append(bad, name)
		}
	}
	add(mount.QuotaMiB != 0 && !virtiofs, "QuotaMiB")
	add(mount.SizeMiB != 0 && kind != MountKindTmpfs && kind != MountKindNamed, "SizeMiB")
	add((mount.NamedMode != "" || mount.NamedKind != "") && kind != MountKindNamed, "NamedMode/NamedKind")
	add(mount.Format != "" && kind != MountKindDisk, "Format")
	add(mount.Fstype != "" && kind != MountKindDisk, "Fstype")
	add(mount.StatVirtualization != "" && !virtiofs, "StatVirtualization")
	add(mount.HostPermissions != "" && !virtiofs, "HostPermissions")
	add(mount.Owner != nil && !virtiofs, "Owner")
	return bad
}

// diskImageFormat returns the core format name. With no explicit format it is
// inferred from the file extension as the core builder does: case-sensitive,
// ".qcow2" and ".vmdk" only, anything else (including a bare dotfile such as
// ".qcow2") raw. An explicit format must be raw, qcow2, or vmdk.
func diskImageFormat(format, host string) (string, error) {
	if format == "" {
		format = "raw"
		if base := filepath.Base(host); filepath.Ext(base) != base {
			switch ext := filepath.Ext(base); ext {
			case ".qcow2", ".vmdk":
				format = strings.TrimPrefix(ext, ".")
			}
		}
	}
	switch format {
	case "raw":
		return "Raw", nil
	case "qcow2":
		return "Qcow2", nil
	case "vmdk":
		return "Vmdk", nil
	default:
		return "", fmt.Errorf("unknown disk image format: %s", format)
	}
}

// prepareModifyMounts is the host-path step shared by Modify and
// ModifyWithResizeTracking: it refuses mount changes this sandbox's native
// library would ignore, then anchors local mount and TLS host paths.
func (s *Sandbox) prepareModifyMounts(opts ModifyOptions) (ModifyOptions, error) {
	if err := checkModifyMounts(opts, s.inner.Library().ModifyMountsSupported); err != nil {
		return opts, err
	}
	opts, err := anchorModifyMounts(opts, s.ContextKind())
	if err != nil {
		return opts, err
	}
	return anchorModifyNetworkTLS(opts, s.ContextKind())
}

// anchorModifyMounts makes relative bind and disk paths absolute before the
// native call runs on another goroutine, so a later working-directory change
// cannot select another host path. Only local backends read them on this host.
func anchorModifyMounts(opts ModifyOptions, kind ContextKind) (ModifyOptions, error) {
	if kind != ContextLocal || len(opts.Mounts) == 0 {
		return opts, nil
	}
	mounts := make(map[string]MountConfig, len(opts.Mounts))
	var cwd string
	for guest, mount := range opts.Mounts {
		for _, hostPath := range []*string{&mount.Bind, &mount.Disk} {
			abs, err := localHostPath(*hostPath, &cwd)
			if err != nil {
				return opts, fmt.Errorf("microsandbox: resolve host path %q for mount %q: %w", *hostPath, guest, err)
			}
			*hostPath = abs
		}
		mounts[guest] = mount
	}
	opts.Mounts = mounts
	return opts, nil
}

// anchorModifyNetworkTLS makes relative TLS certificate and key paths absolute
// before the native call runs on another goroutine. Only local backends read
// them on this host; caller-owned structs and slices are never mutated.
func anchorModifyNetworkTLS(opts ModifyOptions, kind ContextKind) (ModifyOptions, error) {
	if kind != ContextLocal || opts.Network == nil || opts.Network.TLS == nil {
		return opts, nil
	}
	netCopy := *opts.Network
	tlsCopy := *opts.Network.TLS
	var cwd string

	if tlsCopy.UpstreamCACert != nil {
		certs := make([]string, len(tlsCopy.UpstreamCACert))
		for i, p := range tlsCopy.UpstreamCACert {
			abs, err := localHostPath(p, &cwd)
			if err != nil {
				return opts, fmt.Errorf("microsandbox: resolve TLS upstream CA path %q: %w", p, err)
			}
			certs[i] = abs
		}
		tlsCopy.UpstreamCACert = certs
	}
	if tlsCopy.ScopedUpstreamCACert != nil {
		scoped := make([]ScopedUpstreamCACert, len(tlsCopy.ScopedUpstreamCACert))
		for i, entry := range tlsCopy.ScopedUpstreamCACert {
			abs, err := localHostPath(entry.Path, &cwd)
			if err != nil {
				return opts, fmt.Errorf("microsandbox: resolve scoped TLS upstream CA path %q: %w", entry.Path, err)
			}
			entry.Path = abs
			scoped[i] = entry
		}
		tlsCopy.ScopedUpstreamCACert = scoped
	}
	if tlsCopy.InterceptCA != nil {
		caCopy := *tlsCopy.InterceptCA
		if caCopy.CertPath != nil {
			abs, err := localHostPath(*caCopy.CertPath, &cwd)
			if err != nil {
				return opts, fmt.Errorf("microsandbox: resolve TLS intercept CA cert path %q: %w", *caCopy.CertPath, err)
			}
			caCopy.CertPath = &abs
		}
		if caCopy.KeyPath != nil {
			abs, err := localHostPath(*caCopy.KeyPath, &cwd)
			if err != nil {
				return opts, fmt.Errorf("microsandbox: resolve TLS intercept CA key path %q: %w", *caCopy.KeyPath, err)
			}
			caCopy.KeyPath = &abs
		}
		tlsCopy.InterceptCA = &caCopy
	}

	netCopy.TLS = &tlsCopy
	opts.Network = &netCopy
	return opts, nil
}

// checkModifyMounts rejects mount changes when the sandbox's native library
// predates the patch fields and would silently ignore them.
func checkModifyMounts(opts ModifyOptions, supports func() (bool, error)) error {
	if len(opts.Mounts) == 0 && len(opts.MountsRemove) == 0 {
		return nil
	}
	supported, err := supports()
	if err != nil {
		return wrapFFI(err)
	}
	if !supported {
		return wrapFFI(&ffi.Error{
			Kind:    ffi.KindUnsupportedOperation,
			Message: "native SDK does not support modifying mounts; update the native SDK",
		})
	}
	return nil
}

func parseModificationPlan(raw string) (*SandboxModificationPlan, error) {
	var plan SandboxModificationPlan
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return nil, fmt.Errorf("parse modification plan: %w", err)
	}
	return &plan, nil
}

func parseResizeStatus(raw string) ([]ResourceResizeStatus, error) {
	var status []ResourceResizeStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return nil, fmt.Errorf("parse resize status: %w", err)
	}
	return status, nil
}

// resizeTimeoutMillis maps zero or negative budgets to one check and rounds
// positive sub-millisecond budgets up.
func resizeTimeoutMillis(timeout time.Duration) uint64 {
	if timeout <= 0 {
		return 0
	}
	if timeout < time.Millisecond {
		return 1
	}
	return uint64(timeout / time.Millisecond)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func portForModify(bind string, host, guest uint16, protocol PortProtocol) modifyPort {
	if bind == "" {
		bind = "127.0.0.1"
	}
	if protocol == "" {
		protocol = PortProtocolTCP
	}
	return modifyPort{HostBind: bind, HostPort: host, GuestPort: guest, Protocol: protocol}
}
