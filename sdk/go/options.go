package microsandbox

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// SandboxConfig holds configuration for creating a sandbox.
//
// Pass functional options such as WithImage to CreateSandbox. The SDK applies
// them in order to the SandboxConfig before creating the sandbox.
type SandboxConfig struct {
	Name        string
	Image       string
	ImageFstype string
	ImageBind   string
	// RootDisk configures root storage for an OCI image.
	// Construct via the RootDisk factory and set with WithRootDisk.
	RootDisk *RootDiskConfig
	// OCIUpperSizeMiB is honored as a managed root disk of this size when
	// RootDisk is nil.
	//
	// Deprecated: set RootDisk (via WithRootDisk / RootDisk.Managed) instead.
	OCIUpperSizeMiB   uint32
	ociUpperSizeSet   bool
	MemoryMiB         uint32
	CPUs              uint8
	MaxMemoryMiB      uint32
	MaxCPUs           uint8
	CPUPlacement      CPUPlacement
	PlacementProfile  string
	NestedVirt        *bool
	THP               THPPolicy
	Workdir           string
	Shell             string
	SecurityProfile   SecurityProfile
	DeploymentProfile DeploymentProfile
	Hostname          string
	User              string
	Replace           bool
	// ReplaceWithTimeout, if non-nil, sets a specific timeout between
	// SIGTERM and SIGKILL when replacing an existing sandbox. nil means
	// "use the runtime default" (10s when Replace is set). Setting this
	// implies Replace=true. Zero is honored — it skips SIGTERM and
	// SIGKILLs immediately. Use WithReplaceWithTimeout.
	ReplaceWithTimeout *time.Duration
	Env                map[string]string
	Labels             map[string]string
	Detached           bool
	Ephemeral          bool
	Entrypoint         []string
	Cmd                []string
	Init               *InitConfig
	LogLevel           LogLevel
	recordEvents       []string
	recordEventFilters []ffi.EventRecordingFilter
	QuietLogs          bool
	Scripts            map[string]string
	PullPolicy         PullPolicy
	MaxDuration        time.Duration
	IdleTimeout        time.Duration
	// MetricsSampleInterval overrides per-sandbox metrics sampling. A pointer
	// distinguishes unset from an explicit zero (disable).
	MetricsSampleInterval *time.Duration
	// DisableMetricsSample force-disables sampling.
	DisableMetricsSample bool
	// Rlimits apply to every process in the sandbox, including agentd PID 1,
	// and are persisted with the sandbox configuration.
	Rlimits           []Rlimit
	RegistryAuth      *RegistryAuth
	registryAnonymous bool
	// RegistryInsecure pulls the image over plain HTTP instead of HTTPS.
	RegistryInsecure bool
	// RegistryCACerts holds PEM-encoded CA root certificates trusted when
	// pulling the image.
	RegistryCACerts [][]byte
	// RegistryCACertPaths holds paths to PEM files whose contents are read
	// and appended to RegistryCACerts by CreateSandbox.
	RegistryCACertPaths []string
	Ports               map[uint16]uint16 // host port → guest port (TCP)
	PortsUDP            map[uint16]uint16 // host port → guest port (UDP)
	PortBindings        []PortBinding     // explicit bind address host→guest ports
	Vsock               []VsockRoute      // host local IPC → guest host-CID port
	Network             *NetworkConfig
	Proxy               *OutboundProxy
	Secrets             []SecretEntry
	Patches             []PatchConfig
	Volumes             map[string]MountConfig // guest path → mount config
	// Mode selects local lifecycle ownership. Omission defaults to direct mode.
	Mode SandboxMode
	// SupervisorStartPolicy is meaningful only when Mode is supervised.
	SupervisorStartPolicy SupervisorStartPolicy

	secretDefaults SecretDefaults
}

// SnapshotSeed is accepted by RestoreSandbox. Passing a Snapshot or
// passing the resource preserves its typed reference; a string remains a
// backend-relative compatibility reference.
type SnapshotSeed interface {
	string | *Checkpoint
}

// SandboxOption is a functional option for configuring a sandbox.
type SandboxOption func(*SandboxConfig)

// SandboxMode selects who owns local sandbox lifecycle convergence.
type SandboxMode string

const (
	SandboxModeSupervised SandboxMode = "supervised"
	SandboxModeDirect     SandboxMode = "direct"
)

// SupervisorStartPolicy controls how supervised creation resolves the home supervisor.
type SupervisorStartPolicy string

const (
	SupervisorAutostart      SupervisorStartPolicy = "autostart"
	SupervisorRequireRunning SupervisorStartPolicy = "require_running"
)

// WithDirectMode opts into daemonless direct lifecycle ownership.
func WithDirectMode() SandboxOption {
	return func(config *SandboxConfig) {
		config.Mode = SandboxModeDirect
		config.SupervisorStartPolicy = ""
	}
}

// WithSupervisedMode selects supervisor ownership and its startup policy.
func WithSupervisedMode(policy SupervisorStartPolicy) SandboxOption {
	return func(config *SandboxConfig) {
		config.Mode = SandboxModeSupervised
		config.SupervisorStartPolicy = policy
	}
}

// CPUPlacement controls how sandbox vCPU threads are placed on host processors.
type CPUPlacement string

// ExternalMountRestorePolicy selects validation of authorized filesystem mappings.
// Neither policy inherits resources; unmapped filesystems remain unavailable.
type ExternalMountRestorePolicy string

const (
	ExternalMountStrict  ExternalMountRestorePolicy = "strict"
	ExternalMountRelaxed ExternalMountRestorePolicy = "relaxed"
)

const (
	CPUPlacementInherit CPUPlacement = "inherit"
	CPUPlacementAuto    CPUPlacement = "auto"
	CPUPlacementSpread  CPUPlacement = "spread"
	CPUPlacementCompact CPUPlacement = "compact"
)

type persistedSandboxConfig struct {
	Name              string               `json:"name"`
	Image             json.RawMessage      `json:"image"`
	ImageFstype       string               `json:"image_fstype"`
	OCIUpperSizeMiB   uint32               `json:"oci_upper_size_mib"`
	MemoryMiB         uint32               `json:"memory_mib"`
	CPUs              uint8                `json:"cpus"`
	MaxMemoryMiB      uint32               `json:"max_memory_mib"`
	MaxCPUs           uint8                `json:"max_cpus"`
	CPUPlacement      CPUPlacement         `json:"cpu_placement"`
	PlacementProfile  string               `json:"placement_profile"`
	Resources         *persistedResources  `json:"resources"`
	Rlimits           []persistedRlimit    `json:"rlimits"`
	Runtime           *persistedRuntime    `json:"runtime"`
	Workdir           string               `json:"workdir"`
	Shell             string               `json:"shell"`
	SecurityProfile   SecurityProfile      `json:"security_profile"`
	DeploymentProfile DeploymentProfile    `json:"deployment_profile"`
	Hostname          string               `json:"hostname"`
	User              string               `json:"user"`
	Replace           bool                 `json:"replace"`
	Labels            map[string]string    `json:"labels"`
	Detached          bool                 `json:"detached"`
	Lifecycle         *persistedLifecycle  `json:"lifecycle"`
	Entrypoint        []string             `json:"entrypoint"`
	Cmd               []string             `json:"cmd"`
	Init              *persistedInitConfig `json:"init"`
	LogLevel          LogLevel             `json:"log_level"`
	QuietLogs         bool                 `json:"quiet_logs"`
	Scripts           map[string]string    `json:"scripts"`
	PullPolicy        PullPolicy           `json:"pull_policy"`
}

type persistedInitConfig struct {
	Cmd  string      `json:"cmd"`
	Args []string    `json:"args"`
	Env  [][2]string `json:"env"`
}

type persistedResources struct {
	CPUs             uint8        `json:"cpus"`
	MemoryMiB        uint32       `json:"memory_mib"`
	MaxCPUs          uint8        `json:"max_cpus"`
	MaxMemoryMiB     uint32       `json:"max_memory_mib"`
	CPUPlacement     CPUPlacement `json:"cpu_placement"`
	PlacementProfile string       `json:"placement_profile"`
	NestedVirt       *bool        `json:"nested_virt"`
	THP              THPPolicy    `json:"thp"`
}

type persistedRuntime struct {
	Workdir    string            `json:"workdir"`
	Shell      string            `json:"shell"`
	Scripts    map[string]string `json:"scripts"`
	Entrypoint []string          `json:"entrypoint"`
	Cmd        []string          `json:"cmd"`
	Hostname   string            `json:"hostname"`
	User       string            `json:"user"`
	LogLevel   LogLevel          `json:"log_level"`
}

type persistedRlimit struct {
	Resource string `json:"resource"`
	Soft     uint64 `json:"soft"`
	Hard     uint64 `json:"hard"`
}

type persistedLifecycle struct {
	Ephemeral       bool   `json:"ephemeral"`
	MaxDurationSecs uint64 `json:"max_duration_secs"`
	IdleTimeoutSecs uint64 `json:"idle_timeout_secs"`
}

// UnmarshalJSON decodes the persisted Rust sandbox config into the Go SDK's
// public configuration shape.
func (c *SandboxConfig) UnmarshalJSON(data []byte) error {
	var raw persistedSandboxConfig
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	image, imageFstype, rootDisk, err := decodePersistedRootfsSource(raw.Image)
	if err != nil {
		return err
	}
	if raw.ImageFstype != "" {
		imageFstype = raw.ImageFstype
	}
	if raw.OCIUpperSizeMiB != 0 && rootDisk == nil {
		// Legacy flat field from pre-root-disk persisted configs.
		managed := RootDisk.Managed(raw.OCIUpperSizeMiB)
		rootDisk = &managed
	}

	// Mirror a sized managed root disk into the deprecated flat fields so
	// existing readers of OCIUpperSizeMiB keep working.
	var upperSizeMiB uint32
	var upperSizeSet bool
	if rootDisk != nil && rootDisk.kind == RootDiskKindManaged && rootDisk.sizeSet {
		upperSizeMiB = rootDisk.SizeMiB
		upperSizeSet = true
	}

	runtime := persistedRuntime{
		Workdir:    raw.Workdir,
		Shell:      raw.Shell,
		Scripts:    raw.Scripts,
		Entrypoint: raw.Entrypoint,
		Cmd:        raw.Cmd,
		Hostname:   raw.Hostname,
		User:       raw.User,
		LogLevel:   raw.LogLevel,
	}
	if raw.Runtime != nil {
		runtime = *raw.Runtime
	}

	*c = SandboxConfig{
		Name:              raw.Name,
		Image:             image,
		ImageFstype:       imageFstype,
		RootDisk:          rootDisk,
		OCIUpperSizeMiB:   upperSizeMiB,
		ociUpperSizeSet:   upperSizeSet,
		MemoryMiB:         raw.memoryMiB(),
		CPUs:              raw.cpus(),
		MaxMemoryMiB:      raw.maxMemoryMiB(),
		MaxCPUs:           raw.maxCPUs(),
		CPUPlacement:      raw.cpuPlacement(),
		PlacementProfile:  raw.placementProfile(),
		THP:               raw.thp(),
		NestedVirt:        raw.nestedVirt(),
		Rlimits:           decodePersistedRlimits(raw.Rlimits),
		Workdir:           runtime.Workdir,
		Shell:             runtime.Shell,
		SecurityProfile:   raw.SecurityProfile,
		DeploymentProfile: normalizeDeploymentProfile(raw.DeploymentProfile),
		Hostname:          runtime.Hostname,
		User:              runtime.User,
		Replace:           raw.Replace,
		Labels:            raw.Labels,
		Detached:          raw.Detached,
		Ephemeral:         raw.lifecycleEphemeral(),
		Entrypoint:        runtime.Entrypoint,
		Cmd:               runtime.Cmd,
		Init:              decodePersistedInit(raw.Init),
		LogLevel:          runtime.LogLevel,
		QuietLogs:         raw.QuietLogs,
		Scripts:           runtime.Scripts,
		PullPolicy:        raw.PullPolicy,
		MaxDuration:       time.Duration(raw.lifecycleMaxDurationSecs()) * time.Second,
		IdleTimeout:       time.Duration(raw.lifecycleIdleTimeoutSecs()) * time.Second,
	}
	return nil
}

func decodePersistedRlimits(raw []persistedRlimit) []Rlimit {
	if len(raw) == 0 {
		return nil
	}
	limits := make([]Rlimit, 0, len(raw))
	for _, entry := range raw {
		resource, ok := normalizeRlimitResource(entry.Resource)
		if !ok {
			resource = RlimitResource(entry.Resource)
		}
		limits = append(limits, Rlimit{Resource: resource, Soft: entry.Soft, Hard: entry.Hard})
	}
	return limits
}

func (c persistedSandboxConfig) cpus() uint8 {
	if c.Resources != nil {
		return c.Resources.CPUs
	}
	return c.CPUs
}

func (c persistedSandboxConfig) memoryMiB() uint32 {
	if c.Resources != nil {
		return c.Resources.MemoryMiB
	}
	return c.MemoryMiB
}

func (c persistedSandboxConfig) maxCPUs() uint8 {
	if c.Resources != nil {
		if c.Resources.MaxCPUs != 0 {
			return c.Resources.MaxCPUs
		}
		return c.Resources.CPUs
	}
	if c.MaxCPUs != 0 {
		return c.MaxCPUs
	}
	return c.CPUs
}

func (c persistedSandboxConfig) maxMemoryMiB() uint32 {
	if c.Resources != nil {
		if c.Resources.MaxMemoryMiB != 0 {
			return c.Resources.MaxMemoryMiB
		}
		return c.Resources.MemoryMiB
	}
	if c.MaxMemoryMiB != 0 {
		return c.MaxMemoryMiB
	}
	return c.MemoryMiB
}

func (c persistedSandboxConfig) cpuPlacement() CPUPlacement {
	if c.Resources != nil && c.Resources.CPUPlacement != "" {
		return c.Resources.CPUPlacement
	}
	if c.CPUPlacement != "" {
		return c.CPUPlacement
	}
	return CPUPlacementInherit
}

func (c persistedSandboxConfig) placementProfile() string {
	if c.Resources != nil && c.Resources.PlacementProfile != "" {
		return c.Resources.PlacementProfile
	}
	return c.PlacementProfile
}

func (c persistedSandboxConfig) nestedVirt() *bool {
	if c.Resources != nil {
		return c.Resources.NestedVirt
	}
	return nil
}

func (c persistedSandboxConfig) thp() THPPolicy {
	if c.Resources != nil && c.Resources.THP != "" {
		return c.Resources.THP
	}
	return THPMadvise
}

func (c persistedSandboxConfig) lifecycleEphemeral() bool {
	return c.Lifecycle != nil && c.Lifecycle.Ephemeral
}

func (c persistedSandboxConfig) lifecycleMaxDurationSecs() uint64 {
	if c.Lifecycle == nil {
		return 0
	}
	return c.Lifecycle.MaxDurationSecs
}

func (c persistedSandboxConfig) lifecycleIdleTimeoutSecs() uint64 {
	if c.Lifecycle == nil {
		return 0
	}
	return c.Lifecycle.IdleTimeoutSecs
}

// normalizeDeploymentProfile translates the Rust spec's snake_case wire value
// back to the idiomatic public Go spelling used by the functional option.
func normalizeDeploymentProfile(profile DeploymentProfile) DeploymentProfile {
	switch profile {
	case "single_tenant":
		return DeploymentProfileSingleTenant
	case "multi_tenant":
		return DeploymentProfileMultiTenant
	default:
		return profile
	}
}

func decodePersistedInit(raw *persistedInitConfig) *InitConfig {
	if raw == nil {
		return nil
	}
	cfg := &InitConfig{
		Cmd:  raw.Cmd,
		Args: append([]string(nil), raw.Args...),
	}
	if len(raw.Env) > 0 {
		cfg.Env = make(map[string]string, len(raw.Env))
		for _, entry := range raw.Env {
			cfg.Env[entry[0]] = entry[1]
		}
	}
	return cfg
}

func decodePersistedRootfsSource(raw json.RawMessage) (string, string, *RootDiskConfig, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", "", nil, nil
	}

	var plain string
	if err := json.Unmarshal(raw, &plain); err == nil {
		return plain, "", nil, nil
	}

	var tagged map[string]json.RawMessage
	if err := json.Unmarshal(raw, &tagged); err != nil {
		return "", "", nil, err
	}

	if value, ok := tagged["Oci"]; ok {
		var source struct {
			Reference string             `json:"reference"`
			RootDisk  *persistedRootDisk `json:"root_disk"`
			// Legacy flat field from pre-root-disk persisted configs.
			UpperSizeMiB *uint32 `json:"upper_size_mib"`
		}
		if err := json.Unmarshal(value, &source); err != nil {
			return "", "", nil, err
		}
		if source.RootDisk != nil {
			rootDisk, err := source.RootDisk.toConfig()
			if err != nil {
				return "", "", nil, err
			}
			return source.Reference, "", rootDisk, nil
		}
		if source.UpperSizeMiB != nil {
			managed := RootDisk.Managed(*source.UpperSizeMiB)
			return source.Reference, "", &managed, nil
		}
		return source.Reference, "", nil, nil
	}

	if value, ok := tagged["Bind"]; ok {
		var path string
		if err := json.Unmarshal(value, &path); err != nil {
			return "", "", nil, err
		}
		return path, "", nil, nil
	}

	if value, ok := tagged["DiskImage"]; ok {
		var source struct {
			Path   string  `json:"path"`
			Fstype *string `json:"fstype"`
		}
		if err := json.Unmarshal(value, &source); err != nil {
			return "", "", nil, err
		}
		if source.Fstype == nil {
			return source.Path, "", nil, nil
		}
		return source.Path, *source.Fstype, nil, nil
	}

	return "", "", nil, fmt.Errorf("unknown rootfs source variant: %v", tagged)
}

// persistedRootDisk mirrors the serde encoding of the Rust `RootDisk` enum:
// an internally-tagged object with a kebab-case `kind` and per-kind fields.
// `format` carries the serde variant name (`Raw` / `Qcow2`), normalized to
// the SDK's lowercase spelling on decode.
type persistedRootDisk struct {
	Kind    string  `json:"kind"`
	SizeMiB *uint32 `json:"size_mib"`
	Path    string  `json:"path"`
	Format  string  `json:"format"`
	Fstype  string  `json:"fstype"`
	Clone   string  `json:"clone"`
}

func (p persistedRootDisk) toConfig() (*RootDiskConfig, error) {
	cfg := RootDiskConfig{}
	switch p.Kind {
	case "managed":
		cfg.kind = RootDiskKindManaged
	case "tmpfs":
		cfg.kind = RootDiskKindTmpfs
	case "disk-image":
		cfg.kind = RootDiskKindDiskImage
		cfg.Path = p.Path
		cfg.Format = strings.ToLower(p.Format)
		cfg.Fstype = p.Fstype
	case "flat":
		cfg.kind = RootDiskKindFlat
		cfg.Fstype = p.Fstype
		cfg.Clone = FlatClone(p.Clone)
	default:
		return nil, fmt.Errorf("unknown root disk kind: %q", p.Kind)
	}
	if p.SizeMiB != nil {
		cfg.SizeMiB = *p.SizeMiB
		cfg.sizeSet = true
	}
	return &cfg, nil
}

// SecurityProfile selects the in-guest security profile.
type SecurityProfile string

const (
	// SecurityProfileDefault preserves normal guest-root semantics.
	SecurityProfileDefault SecurityProfile = "default"
	// SecurityProfileRestricted applies stronger in-guest hardening.
	SecurityProfileRestricted SecurityProfile = "restricted"
)

// DeploymentProfile selects the host-runtime isolation profile for local deployments.
type DeploymentProfile string

const (
	// DeploymentProfileSingleTenant preserves the requested host-runtime configuration.
	DeploymentProfileSingleTenant DeploymentProfile = "single-tenant"
	// DeploymentProfileMultiTenant enables platform-owned isolation floors.
	DeploymentProfileMultiTenant DeploymentProfile = "multi-tenant"
)

// THPPolicy selects the guest transparent huge-page policy at boot.
type THPPolicy string

// WithForked restores a full snapshot with private copy-on-write memory.
//
// Deprecated: use WithCowMemory instead.
func WithForked() RestoreOption {
	return func(o *RestoreConfig) { o.Forked = true }
}

// WithCowMemory restores a full snapshot with private copy-on-write memory.
// It cannot be combined with a fresh boot or disk-only restore.
func WithCowMemory() RestoreOption {
	return func(o *RestoreConfig) { o.CowMemory = true }
}

// WithExternalMountPolicy selects strict (default) or relaxed validation of mapped filesystems.
// It does not authorize or inherit host resources.
func WithExternalMountPolicy(policy ExternalMountRestorePolicy) RestoreOption {
	return func(o *RestoreConfig) { o.ExternalMountPolicy = policy }
}

const (
	// THPAlways transparently uses huge pages for eligible anonymous mappings.
	THPAlways THPPolicy = "always"
	// THPMadvise uses huge pages only for mappings that explicitly request them.
	THPMadvise THPPolicy = "madvise"
	// THPNever disables transparent huge pages for anonymous mappings.
	THPNever THPPolicy = "never"
)

// WithImage sets the container image to use (e.g. "python:3.12").
func WithImage(image string) SandboxOption {
	return func(o *SandboxConfig) { o.Image = image }
}

// RootDiskConfig describes root storage for an OCI image. Construct via the
// RootDisk factory:
//
//	microsandbox.RootDisk.Managed(8192)
//	microsandbox.RootDisk.Tmpfs(microsandbox.RootDiskTmpfsOptions{SizeMiB: 512})
//	microsandbox.RootDisk.Disk("./scratch.img", microsandbox.RootDiskImageOptions{Fstype: "ext4"})
//
// Use the factory rather than constructing the struct directly: it enforces
// the mutually-exclusive kinds (managed / tmpfs / disk-image / flat).
type RootDiskConfig struct {
	// kind is the discriminator. Exposed via Kind() for callers that need
	// to introspect; setting fields below directly is discouraged.
	kind RootDiskKind

	// SizeMiB is the size in MiB for managed and tmpfs root disks. A
	// user-supplied disk image is sized by the image file itself.
	SizeMiB uint32
	sizeSet bool
	// Path is the host path of a disk-image root disk.
	Path string
	// Format is the disk image format ("raw" or "qcow2"); derived from the
	// path extension when empty. vmdk is not supported as a root disk.
	Format string
	// Fstype is the inner filesystem type of a disk-image root disk
	// (e.g. "ext4"). Empty means ext4.
	Fstype string
	// Clone controls private flat-root provisioning. Empty resolves to auto.
	Clone FlatClone
}

// RootDiskKind discriminates between root disk flavours.
type RootDiskKind uint8

const (
	// RootDiskKindManaged is a sparse ext4 created and owned by
	// microsandbox in the sandbox dir. Persistent; grow-only via modify.
	RootDiskKindManaged RootDiskKind = iota + 1
	// RootDiskKindTmpfs is a RAM-backed upper: ephemeral, pristine on
	// every boot, and its size counts against guest memory.
	RootDiskKindTmpfs
	// RootDiskKindDiskImage is a user-supplied disk image attached
	// writable as the upper. User-owned lifecycle.
	RootDiskKindDiskImage
	// RootDiskKindFlat is one complete OCI filesystem without guest OverlayFS.
	RootDiskKindFlat
)

// FlatClone controls how a private sandbox disk is created from a cached flat base.
type FlatClone string

const (
	FlatCloneAuto    FlatClone = "auto"
	FlatCloneCopy    FlatClone = "copy"
	FlatCloneReflink FlatClone = "reflink"
)

// Kind reports which flavour of root disk this is.
func (r RootDiskConfig) Kind() RootDiskKind { return r.kind }

// RootDiskTmpfsOptions tunes the RootDisk.Tmpfs factory.
type RootDiskTmpfsOptions struct {
	// SizeMiB caps the tmpfs upper. Zero means the runtime default
	// (half the sandbox memory).
	SizeMiB uint32
}

// RootDiskImageOptions tunes the RootDisk.Disk factory.
type RootDiskImageOptions struct {
	// Format hint ("raw", "qcow2"). Optional; derived from the path
	// extension when empty. vmdk is not supported as a root disk.
	Format string
	// Fstype hint ("ext4", "xfs"). Optional; ext4 when empty.
	Fstype string
}

// RootDiskFlatOptions tunes the RootDisk.Flat factory.
type RootDiskFlatOptions struct {
	// SizeMiB is the final guest capacity. Zero selects the runtime default.
	SizeMiB uint32
	// Fstype is reserved for generated filesystem selection; currently ext4.
	Fstype string
	// Clone selects auto, copy, or strict reflink provisioning.
	Clone FlatClone
}

// rootDiskFactory is the factory namespace for constructing RootDiskConfig
// values. Invoke through the package-level RootDisk value.
type rootDiskFactory struct{}

// RootDisk is the factory namespace for root disk configurations.
//
//	microsandbox.WithRootDisk(microsandbox.RootDisk.Managed(8192))
//	microsandbox.WithRootDisk(microsandbox.RootDisk.Tmpfs(microsandbox.RootDiskTmpfsOptions{SizeMiB: 512}))
var RootDisk rootDiskFactory

// Managed returns a managed root disk of the given size in MiB: a sparse
// ext4 created and owned by microsandbox. The size must be greater than zero.
func (rootDiskFactory) Managed(sizeMiB uint32) RootDiskConfig {
	return RootDiskConfig{
		kind:    RootDiskKindManaged,
		SizeMiB: sizeMiB,
		sizeSet: true,
	}
}

// Tmpfs returns a RAM-backed root disk: ephemeral, pristine on every boot.
func (rootDiskFactory) Tmpfs(opts RootDiskTmpfsOptions) RootDiskConfig {
	return RootDiskConfig{
		kind:    RootDiskKindTmpfs,
		SizeMiB: opts.SizeMiB,
		sizeSet: opts.SizeMiB != 0,
	}
}

// Disk returns a root disk backed by a user-supplied disk image, attached
// writable. microsandbox never creates, resizes, or deletes the image.
func (rootDiskFactory) Disk(path string, opts RootDiskImageOptions) RootDiskConfig {
	return RootDiskConfig{
		kind:   RootDiskKindDiskImage,
		Path:   path,
		Format: opts.Format,
		Fstype: opts.Fstype,
	}
}

// Flat returns a complete microsandbox-owned OCI rootfs mounted without guest OverlayFS.
func (rootDiskFactory) Flat(opts RootDiskFlatOptions) RootDiskConfig {
	return RootDiskConfig{
		kind:    RootDiskKindFlat,
		SizeMiB: opts.SizeMiB,
		sizeSet: opts.SizeMiB != 0,
		Fstype:  opts.Fstype,
		Clone:   opts.Clone,
	}
}

// WithRootDisk configures root storage for an OCI image.
// It is valid only with WithImage when the image resolves to an OCI reference.
func WithRootDisk(disk RootDiskConfig) SandboxOption {
	return func(o *SandboxConfig) { o.RootDisk = &disk }
}

// WithOCIUpperSize sets the writable overlay upper size for an OCI image, in MiB.
//
// Deprecated: use WithRootDisk(RootDisk.Managed(mebibytes)) instead.
func WithOCIUpperSize(mebibytes uint32) SandboxOption {
	return WithRootDisk(RootDisk.Managed(mebibytes))
}

// WithImageDisk sets a disk image as the sandbox root filesystem and provides
// an optional inner filesystem hint (for example "ext4"). The disk format is
// inferred from the path extension (.qcow2, .raw, or .vmdk).
func WithImageDisk(path string, fstype string) SandboxOption {
	return func(o *SandboxConfig) {
		o.Image = path
		o.ImageFstype = fstype
	}
}

// WithBindRootfs uses a host directory directly as the sandbox root filesystem
// (a bind rootfs): the directory's contents become the guest root filesystem
// as-is, with no OCI pull and no overlay. Mutually exclusive with WithImage,
// WithImageDisk.
func WithBindRootfs(path string) SandboxOption {
	return func(o *SandboxConfig) { o.ImageBind = path }
}

// WithSnapshotDiskOnly cold-boots only the disk state carried by a full snapshot.
// Use with RestoreSandbox.
func WithSnapshotDiskOnly() RestoreOption {
	return func(o *RestoreConfig) { o.SnapshotDiskOnly = true }
}

// WithSnapshotBase supplies the exact base snapshot or standalone base archive for a delta archive.
func WithSnapshotBase(base string) RestoreOption {
	return func(o *RestoreConfig) { o.SnapshotBase = base }
}

// WithMemory sets the memory limit in MiB (default 512MiB).
func WithMemory(mebibytes uint32) SandboxOption {
	return func(o *SandboxConfig) { o.MemoryMiB = mebibytes }
}

// WithCPUs sets the CPU limit in whole cores (default 1).
func WithCPUs(cpus uint8) SandboxOption {
	return func(o *SandboxConfig) { o.CPUs = cpus }
}

// WithMaxMemory sets the boot-time maximum hotpluggable memory in MiB.
func WithMaxMemory(mebibytes uint32) SandboxOption {
	return func(o *SandboxConfig) { o.MaxMemoryMiB = mebibytes }
}

// WithMaxCPUs sets the boot-time maximum possible vCPU count.
func WithMaxCPUs(cpus uint8) SandboxOption {
	return func(o *SandboxConfig) { o.MaxCPUs = cpus }
}

// WithCPUPlacement selects the host placement policy for sandbox vCPU threads.
func WithCPUPlacement(policy CPUPlacement) SandboxOption {
	return func(o *SandboxConfig) { o.CPUPlacement = policy }
}

// WithPlacementProfile selects a host-defined placement profile by name.
func WithPlacementProfile(profile string) SandboxOption {
	return func(o *SandboxConfig) { o.PlacementProfile = profile }
}

// WithNestedVirt enables or disables nested virtualization for local sandboxes.
func WithNestedVirt(enabled bool) SandboxOption {
	return func(o *SandboxConfig) { o.NestedVirt = &enabled }
}

// WithTHP selects the guest transparent huge-page policy applied at boot.
func WithTHP(policy THPPolicy) SandboxOption {
	return func(o *SandboxConfig) { o.THP = policy }
}

// WithWorkdir sets the working directory inside the sandbox.
func WithWorkdir(path string) SandboxOption {
	return func(o *SandboxConfig) { o.Workdir = path }
}

// WithShell sets the default shell binary path inside the guest.
// Defaults to /bin/sh on most images.
func WithShell(shell string) SandboxOption {
	return func(o *SandboxConfig) { o.Shell = shell }
}

// WithSecurityProfile selects the in-guest security profile.
func WithSecurityProfile(profile SecurityProfile) SandboxOption {
	return func(o *SandboxConfig) { o.SecurityProfile = profile }
}

// WithDeploymentProfile selects the host-runtime isolation profile.
// Managed backends may enforce their own profile.
func WithDeploymentProfile(profile DeploymentProfile) SandboxOption {
	return func(o *SandboxConfig) { o.DeploymentProfile = profile }
}

// WithEnv adds environment variables to the sandbox. Called repeatedly,
// the maps merge; later keys overwrite earlier ones.
func WithEnv(env map[string]string) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Env == nil {
			o.Env = make(map[string]string, len(env))
		}
		for k, v := range env {
			o.Env[k] = v
		}
	}
}

// WithLabels attaches labels to the sandbox for metrics attribution. Called
// repeatedly, the maps merge; later keys overwrite earlier ones. Keys must not
// use the reserved prefixes "sandbox.", "microsandbox.", or "service.".
func WithLabels(labels map[string]string) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Labels == nil {
			o.Labels = make(map[string]string, len(labels))
		}
		for k, v := range labels {
			o.Labels[k] = v
		}
	}
}

// WithLabel attaches a single label to the sandbox. See WithLabels.
func WithLabel(key, value string) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Labels == nil {
			o.Labels = make(map[string]string, 1)
		}
		o.Labels[key] = value
	}
}

// WithHostname sets the guest hostname.
func WithHostname(hostname string) SandboxOption {
	return func(o *SandboxConfig) { o.Hostname = hostname }
}

// WithUser sets the user to run the sandbox process as (UID or name).
func WithUser(user string) SandboxOption {
	return func(o *SandboxConfig) { o.User = user }
}

// WithReplace stops any existing sandbox with the same name before
// creating. Sends SIGTERM, waits up to 10s for graceful exit, then
// escalates to SIGKILL. Use WithReplaceWithTimeout to set a different
// timeout or skip SIGTERM entirely.
func WithReplace() SandboxOption {
	return func(o *SandboxConfig) { o.Replace = true }
}

// WithReplaceWithTimeout is like WithReplace but with a caller-specified
// timeout between SIGTERM and SIGKILL. Implies WithReplace — calling
// this alone is enough. A zero duration skips SIGTERM and SIGKILLs
// immediately.
func WithReplaceWithTimeout(timeout time.Duration) SandboxOption {
	return func(o *SandboxConfig) {
		o.Replace = true
		t := timeout
		o.ReplaceWithTimeout = &t
	}
}

// WithDetached creates a direct-mode sandbox without caller lifecycle ownership.
// Supervised sandboxes already survive the creating process, so the option is a
// compatibility no-op for their ownership semantics. Reattach via GetSandbox.
func WithDetached() SandboxOption {
	return func(o *SandboxConfig) { o.Detached = true }
}

// WithEphemeral marks whether the runtime should remove the sandbox's DB row,
// on-disk state, logs, and captured output after it reaches a terminal status.
func WithEphemeral(ephemeral bool) SandboxOption {
	return func(o *SandboxConfig) { o.Ephemeral = ephemeral }
}

// WithEntrypoint overrides the image ENTRYPOINT used by default-workload execution.
// Literal Exec, Attach, and Shell calls ignore it. This is the user workload,
// not guest PID 1 — for that, use WithInit.
func WithEntrypoint(cmd ...string) SandboxOption {
	return func(o *SandboxConfig) { o.Entrypoint = append([]string{}, cmd...) }
}

// WithCmd overrides the image CMD used by default-workload execution.
// Calling WithCmd with no arguments explicitly clears the image CMD.
func WithCmd(cmd ...string) SandboxOption {
	return func(o *SandboxConfig) { o.Cmd = append([]string{}, cmd...) }
}

// WithInit hands off PID 1 to a guest init binary.
//
//	microsandbox.WithInit(microsandbox.Init.Auto())
//	microsandbox.WithInit(microsandbox.Init.Cmd("/lib/systemd/systemd",
//	    microsandbox.InitOptions{Args: []string{"--unit=multi-user.target"}}))
func WithInit(cfg InitConfig) SandboxOption {
	return func(o *SandboxConfig) {
		c := cfg
		o.Init = &c
	}
}

// WithLogLevel sets the sandbox process log level.
func WithLogLevel(level LogLevel) SandboxOption {
	return func(o *SandboxConfig) { o.LogLevel = level }
}

// WithRecordEventFilters sets the event recording filters. Pass none to disable recording.
func WithRecordEventFilters(filters ...EventRecordingFilter) SandboxOption {
	requested := eventFiltersToFFI(filters)
	return func(config *SandboxConfig) {
		config.recordEvents = nil
		config.recordEventFilters = requested
	}
}

// WithRecordEvents sets the categories to record. Pass none to disable recording.
func WithRecordEvents(categories ...EventCategory) SandboxOption {
	names := eventCategoryNames(categories)
	return func(config *SandboxConfig) {
		config.recordEvents = names
		config.recordEventFilters = nil
	}
}

// WithQuietLogs suppresses sandbox-level log output.
func WithQuietLogs() SandboxOption {
	return func(o *SandboxConfig) { o.QuietLogs = true }
}

// WithScripts attaches named scripts that can be invoked via the agent.
// Multiple calls merge; later entries overwrite earlier ones with the same name.
func WithScripts(scripts map[string]string) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Scripts == nil {
			o.Scripts = make(map[string]string, len(scripts))
		}
		for k, v := range scripts {
			o.Scripts[k] = v
		}
	}
}

// WithPullPolicy controls when the runtime pulls the image.
func WithPullPolicy(p PullPolicy) SandboxOption {
	return func(o *SandboxConfig) { o.PullPolicy = p }
}

// WithMaxDuration caps the sandbox's total runtime. Zero means unlimited.
// The duration must be a non-negative whole number of seconds.
func WithMaxDuration(d time.Duration) SandboxOption {
	return func(o *SandboxConfig) { o.MaxDuration = d }
}

// WithIdleTimeout stops the sandbox after a period without exec activity.
// Zero means unlimited. The duration must be a non-negative whole number of seconds.
func WithIdleTimeout(d time.Duration) SandboxOption {
	return func(o *SandboxConfig) { o.IdleTimeout = d }
}

// WithMetricsSampleInterval overrides per-sandbox metrics sampling. Zero
// disables sampling. Fractional milliseconds are rejected.
func WithMetricsSampleInterval(interval time.Duration) SandboxOption {
	return func(o *SandboxConfig) {
		o.MetricsSampleInterval = &interval
		o.DisableMetricsSample = false
	}
}

// WithDisableMetricsSample force-disables metrics sampling. Applying it clears
// any previously configured sampling interval; the last option wins.
func WithDisableMetricsSample() SandboxOption {
	return func(o *SandboxConfig) {
		o.DisableMetricsSample = true
		o.MetricsSampleInterval = nil
	}
}

// WithSandboxRlimits sets sandbox-wide resource limits. The slice is copied and
// replaces any previously configured limits.
func WithSandboxRlimits(limits ...Rlimit) SandboxOption {
	copy := append([]Rlimit(nil), limits...)
	return func(o *SandboxConfig) { o.Rlimits = copy }
}

// WithRegistryAuth sets credentials for pulling private OCI images.
func WithRegistryAuth(auth RegistryAuth) SandboxOption {
	return func(o *SandboxConfig) {
		a := auth
		o.RegistryAuth = &a
		o.registryAnonymous = false
	}
}

// WithRegistryAnonymous pulls without credentials, even when the OS keyring,
// registry configuration or Docker's credential store has some for the registry.
func WithRegistryAnonymous() SandboxOption {
	return func(o *SandboxConfig) {
		o.RegistryAuth = nil
		o.registryAnonymous = true
	}
}

// WithRegistryInsecure pulls the image over plain HTTP instead of HTTPS, for
// local registries served without TLS (e.g. "localhost:5050/my-app:latest").
// The cloud backend rejects this override.
func WithRegistryInsecure() SandboxOption {
	return func(o *SandboxConfig) { o.RegistryInsecure = true }
}

// WithRegistryCACerts trusts a PEM-encoded CA bundle when pulling the image,
// for registries served with a private certificate authority. Called
// repeatedly, the bundles accumulate. The cloud backend rejects this override.
func WithRegistryCACerts(pem []byte) SandboxOption {
	return func(o *SandboxConfig) {
		o.RegistryCACerts = append(o.RegistryCACerts, append([]byte(nil), pem...))
	}
}

// WithRegistryCACertsPath is WithRegistryCACerts with the PEM bundle read from
// a file. The file is read by CreateSandbox, which fails if it is unreadable.
// Called repeatedly, the bundles accumulate. The cloud backend rejects this
// override.
func WithRegistryCACertsPath(path string) SandboxOption {
	return func(o *SandboxConfig) {
		o.RegistryCACertPaths = append(o.RegistryCACertPaths, path)
	}
}

// WithPorts makes TCP services running in the sandbox reachable on localhost
// ports on the host. Each map entry exposes guest port value on host port key.
func WithPorts(ports map[uint16]uint16) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Ports == nil {
			o.Ports = make(map[uint16]uint16, len(ports))
		}
		for h, g := range ports {
			o.Ports[h] = g
		}
	}
}

// WithPortsUDP makes UDP services running in the sandbox reachable on localhost
// ports on the host. Each map entry exposes guest port value on host port key.
func WithPortsUDP(ports map[uint16]uint16) SandboxOption {
	return func(o *SandboxConfig) {
		if o.PortsUDP == nil {
			o.PortsUDP = make(map[uint16]uint16, len(ports))
		}
		for h, g := range ports {
			o.PortsUDP[h] = g
		}
	}
}

// PortBinding describes how to expose a service running in the sandbox on a
// specific host address and port.
// Protocol defaults to TCP when empty. Use Bind "0.0.0.0" to expose the
// published port on all IPv4 interfaces.
type PortBinding struct {
	Bind      string
	HostPort  uint16
	GuestPort uint16
	Protocol  PortProtocol
}

// PortProtocol identifies the protocol for an exposed sandbox service.
type PortProtocol string

const (
	PortProtocolTCP PortProtocol = "tcp"
	PortProtocolUDP PortProtocol = "udp"
)

// WithPortBindings makes services running in the sandbox reachable on explicit
// host addresses and ports.
func WithPortBindings(bindings ...PortBinding) SandboxOption {
	return func(o *SandboxConfig) {
		o.PortBindings = append(o.PortBindings, bindings...)
	}
}

// VsockRoute exposes a host Unix socket or local Windows named pipe through
// virtio-vsock host CID 2. SocketType defaults to stream when empty.
type VsockRoute struct {
	HostSocket string
	Port       uint32
	SocketType VsockSocketType
}

// VsockSocketType identifies the message semantics of a vsock route.
type VsockSocketType string

const (
	VsockSocketTypeStream VsockSocketType = "stream"
	VsockSocketTypeDgram  VsockSocketType = "dgram"
)

// WithVsock appends guest-to-host vsock routes backed by local host IPC.
func WithVsock(routes ...VsockRoute) SandboxOption {
	return func(o *SandboxConfig) {
		o.Vsock = append(o.Vsock, routes...)
	}
}

// WithNetwork sets the network configuration for the sandbox.
func WithNetwork(net *NetworkConfig) SandboxOption {
	return func(o *SandboxConfig) { o.Network = net }
}

// WithInterceptTLS enables TLS interception while preserving existing network and
// TLS settings. A later WithNetwork replaces the network configuration.
func WithInterceptTLS() SandboxOption {
	return func(o *SandboxConfig) {
		network := NetworkConfig{}
		if o.Network != nil {
			network = *o.Network
		}
		if network.TLS == nil {
			network.TLS = &TLSConfig{}
		}
		o.Network = &network
	}
}

// WithProxy sets the single proxy used for outbound sandbox connections.
func WithProxy(proxy *OutboundProxy) SandboxOption {
	return func(o *SandboxConfig) { o.Proxy = proxy }
}

// WithSecrets appends credential secrets to the sandbox. Secrets never enter
// the VM; the network proxy substitutes them at the transport layer.
func WithSecrets(secrets ...SecretEntry) SandboxOption {
	return func(o *SandboxConfig) { o.Secrets = append(o.Secrets, secrets...) }
}

// WithSecretDefaults configures sandbox-wide placeholder passthrough and blocking.
// Calls add hosts, and the last explicit action overrides NetworkConfig.SecretViolationAction.
func WithSecretDefaults(defaults SecretDefaults) SandboxOption {
	return func(o *SandboxConfig) {
		o.secretDefaults.AllowPlaceholdersFor = append(o.secretDefaults.AllowPlaceholdersFor, defaults.AllowPlaceholdersFor...)
		if defaults.ViolationAction != ViolationActionDefault {
			o.secretDefaults.ViolationAction = defaults.ViolationAction
		}
	}
}

// WithAllowSecretPlaceholdersFor lets the given hosts receive unchanged secret
// placeholders by default. Repeated calls add hosts. A per-secret blocking action
// overrides this default. Credential destinations are still set per secret.
func WithAllowSecretPlaceholdersFor(hosts ...string) SandboxOption {
	return WithSecretDefaults(SecretDefaults{AllowPlaceholdersFor: hosts})
}

// WithPatches appends rootfs patches applied before the VM boots.
// Patches are only compatible with OverlayFS rootfs (not disk images).
func WithPatches(patches ...PatchConfig) SandboxOption {
	return func(o *SandboxConfig) { o.Patches = append(o.Patches, patches...) }
}

// ---------------------------------------------------------------------------
// Init (PID 1 handoff)
// ---------------------------------------------------------------------------

// InitConfig describes a guest PID-1 init process. Construct via the Init
// factory.
type InitConfig struct {
	Cmd  string
	Args []string
	Env  map[string]string
}

// InitOptions tunes the Init factory beyond the required cmd.
type InitOptions struct {
	Args []string
	Env  map[string]string
}

type initFactory struct{}

// Init is the factory namespace for InitConfig values.
//
//	microsandbox.WithInit(microsandbox.Init.Auto())
//	microsandbox.WithInit(microsandbox.Init.Cmd("/sbin/init", microsandbox.InitOptions{}))
var Init initFactory

// Auto uses a known image ENTRYPOINT init when present, preserving attached
// init-entrypoint commands, otherwise it delegates to agentd to probe common init paths.
func (initFactory) Auto() InitConfig { return InitConfig{Cmd: "auto"} }

// Cmd sets the init binary path with optional args/env.
func (initFactory) Cmd(cmd string, opts InitOptions) InitConfig {
	return InitConfig{Cmd: cmd, Args: append([]string(nil), opts.Args...), Env: opts.Env}
}

// ---------------------------------------------------------------------------
// Registry credentials
// ---------------------------------------------------------------------------

// RegistryAuth carries credentials for a private OCI registry.
type RegistryAuth struct {
	Username string
	Password string
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

// OutboundProxy configures the single proxy used for outbound connections.
// Construct one with a protocol-specific function such as HTTPConnectProxy.
type OutboundProxy struct {
	protocol       string
	address        string
	userID         string
	username       string
	password       SecretSource
	hasCredentials bool
}

// SecretSource identifies a host-side source for secret material.
type SecretSource struct {
	kind      string
	varName   string
	reference string
}

// SecretSourceEnv resolves secret material from a host environment variable.
func SecretSourceEnv(variable string) SecretSource {
	return SecretSource{kind: "env", varName: variable}
}

// SecretSourceStore resolves secret material from a host secret-store reference.
func SecretSourceStore(reference string) SecretSource {
	return SecretSource{kind: "store", reference: reference}
}

// SOCKS4ProxyOptions configures optional SOCKS4 handshake fields.
type SOCKS4ProxyOptions struct {
	// UserID is the optional user ID sent during the SOCKS4 handshake.
	UserID string
}

// SOCKS4Proxy configures a SOCKS4 outbound proxy at address.
func SOCKS4Proxy(address string, options ...SOCKS4ProxyOptions) *OutboundProxy {
	proxy := &OutboundProxy{protocol: "socks4", address: address}
	if len(options) > 0 {
		proxy.userID = options[0].UserID
	}
	return proxy
}

// SOCKS5Proxy configures a SOCKS5 outbound proxy at address.
func SOCKS5Proxy(address string) *OutboundProxy {
	return &OutboundProxy{protocol: "socks5", address: address}
}

// HTTPConnectProxy configures an HTTP proxy that opens outbound TCP tunnels
// with CONNECT at address. Add Credentials for HTTP Basic authentication.
func HTTPConnectProxy(address string) *OutboundProxy {
	return &OutboundProxy{protocol: "http_connect", address: address}
}

// Credentials returns a copy configured with SOCKS5 or HTTP CONNECT username
// authentication and a host-side password source.
func (p *OutboundProxy) Credentials(username string, password SecretSource) *OutboundProxy {
	if p == nil {
		return nil
	}
	proxy := *p
	proxy.username = username
	proxy.password = password
	proxy.hasCredentials = true
	return &proxy
}

// NetworkConfig configures the sandbox network stack.
type NetworkConfig struct {
	// Rules are custom ordered allow/deny rules (first match wins). Use
	// DefaultEgress / DefaultIngress to set fall-through behaviour.
	Rules []PolicyRule

	// DefaultEgress is "allow" or "deny"; falls through here when no rule
	// matches an outbound connection. Defaults to "deny".
	DefaultEgress PolicyAction

	// DefaultIngress is "allow" or "deny"; falls through here when no rule
	// matches an inbound connection. Defaults to "allow".
	DefaultIngress PolicyAction

	// DenyDomains is a list of exact domain names to refuse DNS resolution for.
	DenyDomains []string

	// DenyDomainSuffixes is a list of domain suffixes (e.g. ".ads") to block.
	DenyDomainSuffixes []string

	// DNS configures the in-VM DNS proxy.
	DNS *DNSConfig

	// DNSRebindProtection is a legacy convenience; prefer DNS.RebindProtection.
	// When DNS is also set, the nested value wins.
	DNSRebindProtection *bool

	// TLS configures the transparent TLS interception proxy.
	TLS *TLSConfig

	// DisableStrict opts out of strict hostname policy enforcement.
	// The zero value keeps strict mode enabled.
	DisableStrict bool

	// Ports makes sandbox TCP services reachable on localhost ports on the host.
	Ports map[uint16]uint16

	// PortBindings makes sandbox services reachable on explicit host bind addresses.
	PortBindings []PortBinding

	// TCPAcceptQueueSize sets the accept-queue depth for published TCP port listeners,
	// 1 to 2147483647. Nil keeps the default, 1024; the host kernel clamps it to its somaxconn.
	TCPAcceptQueueSize *uint32

	// MaxInboundTCPConnections caps active inbound TCP connections; zero is unlimited. Nil uses the runtime default.
	MaxInboundTCPConnections *uint

	// IPv4Pool is used to derive per-sandbox /30 guest subnets.
	// Defaults to "172.16.0.0/12".
	IPv4Pool string

	// IPv6Pool is used to derive per-sandbox /64 guest prefixes.
	// Defaults to "fd42:6d73:62::/48".
	IPv6Pool string

	// NAT64Prefixes are NAT64 /96 prefixes used for policy classification.
	// Defaults to "64:ff9b::/96".
	NAT64Prefixes []string

	// MaxConnections caps TCP connections.
	// Deprecated: use MaxTCPConnections instead; specifying both is an error.
	MaxConnections *uint
	// MaxTCPConnections caps TCP connections; zero means unlimited.
	MaxTCPConnections *uint
	// MaxUDPConnections caps UDP relay sessions. Defaults to unlimited for single-tenant and 1024 for multi-tenant; zero means unlimited.
	MaxUDPConnections *uint

	// RateLimiter configures local egress and ingress traffic limits. Nil means
	// unlimited in both directions.
	RateLimiter *NetworkRateLimiterConfig

	// SecretViolationAction is the sandbox-wide action for blocked placeholders.
	SecretViolationAction ViolationAction

	// TrustHostCAs ships the host's extra CA bundles into the guest.
	TrustHostCAs *bool

	// HTTP configures HTTP denial responses.
	HTTP *HTTPConfig
}

// HTTPDenyResponseFormat selects the denial response contract.
type HTTPDenyResponseFormat string

const (
	// HTTPDenyResponseText preserves legacy plain-text network denials.
	HTTPDenyResponseText HTTPDenyResponseFormat = "text"
	// HTTPDenyResponseJSON enables JSON network and secret denials.
	HTTPDenyResponseJSON HTTPDenyResponseFormat = "json"
)

// HTTPConfig configures HTTP denial responses.
type HTTPConfig struct {
	// DenyResponseFormat defaults to JSON when empty.
	DenyResponseFormat HTTPDenyResponseFormat
	// DenyMessage sets the legacy text message with {host} substitution.
	// Deprecated: use JSON mode and NetworkDenyMessage for new integrations.
	DenyMessage string
	// DenyResponse enables readable HTTP denial responses. A nil HTTP config enables JSON
	// responses by default; when supplying HTTPConfig, set true to keep them enabled.
	DenyResponse bool
	// NetworkDenyMessage sets the network-denial JSON message in JSON mode. Requires DenyResponse.
	// Used as-is. Empty uses the default message.
	NetworkDenyMessage string
	// SecretDenyMessage sets the literal secret-denial JSON message.
	// Empty uses the default message. Requires DenyResponse and JSON mode.
	SecretDenyMessage string
}

// DNSConfig configures the in-VM DNS proxy.
type DNSConfig struct {
	// RebindProtection blocks DNS rebinding attacks (default true).
	RebindProtection *bool
	// Nameservers is a list of upstream resolvers (e.g. "1.1.1.1:53").
	Nameservers []string
	// QueryTimeoutMs caps DNS query latency.
	QueryTimeoutMs *uint64
}

// RateLimiterConfig limits one traffic direction. A nil bucket leaves that
// dimension unlimited.
type RateLimiterConfig struct {
	// Bandwidth caps throughput in bytes.
	Bandwidth *TokenBucketConfig
	// Ops caps packet rate in frames.
	Ops *TokenBucketConfig
}

// NetworkRateLimiterConfig groups local network limits by traffic direction.
type NetworkRateLimiterConfig struct {
	// Egress throttles guest-to-runtime traffic. Nil means unlimited.
	Egress *RateLimiterConfig
	// Ingress throttles runtime-to-guest traffic. Nil means unlimited.
	Ingress *RateLimiterConfig
}

// TokenBucketConfig describes a token bucket. The bucket starts full and
// refills continuously: Size tokens every RefillTime.
type TokenBucketConfig struct {
	// Size is the bucket capacity in tokens: bytes for bandwidth buckets,
	// frames for ops buckets.
	Size uint64
	// RefillTime is the time it takes to refill Size tokens. It must be at
	// least one millisecond and a whole number of milliseconds.
	RefillTime time.Duration
	// OneTimeBurst grants extra tokens available at startup; the burst
	// never refills. Optional.
	OneTimeBurst uint64
}

// PolicyRule is a single firewall rule.
type PolicyRule struct {
	Action      PolicyAction
	Direction   PolicyDirection
	Destination string // "*", "loopback", "private", "link-local", "metadata",
	// "multicast", "public", "host", an IP ("1.1.1.1"), a CIDR
	// ("10.0.0.0/8"), a domain suffix (".internal"), or a plain domain
	// ("api.example.com").

	// Protocol is the legacy single-protocol field. Prefer Protocols when
	// matching multiple. The empty string means any.
	Protocol PolicyProtocol
	// Protocols is a multi-protocol set (empty = any).
	Protocols []PolicyProtocol

	// Port is a single port ("443") or range ("8000-9000").
	Port string
	// Ports lets callers pass several values at once.
	Ports []string
}

// networkRuleFactory constructs semantic low-level rules shared with the
// other SDKs.
type networkRuleFactory struct{}

// Rule is the factory namespace for semantic low-level policy rules.
var Rule networkRuleFactory

// AllowDNS permits gateway UDP/53 and TCP/53.
func (networkRuleFactory) AllowDNS() PolicyRule {
	return PolicyRule{
		Action:      PolicyActionAllow,
		Direction:   PolicyDirectionEgress,
		Destination: "host",
		Protocols:   []PolicyProtocol{PolicyProtocolUDP, PolicyProtocolTCP},
		Port:        "53",
	}
}

// DenyDNS blocks gateway UDP/53 and TCP/53.
func (networkRuleFactory) DenyDNS() PolicyRule {
	rule := Rule.AllowDNS()
	rule.Action = PolicyActionDeny
	return rule
}

// ScopedUpstreamCACert configures an upstream CA bundle for a host pattern.
type ScopedUpstreamCACert struct {
	// Pattern is an exact host or "*.suffix" wildcard.
	Pattern string

	// Path is the path to a CA bundle trusted for matching upstream hosts.
	Path string
}

// ScopedVerifyUpstream configures upstream certificate verification for a host pattern.
type ScopedVerifyUpstream struct {
	// Pattern is an exact host or "*.suffix" wildcard.
	Pattern string

	// Verify controls upstream certificate verification for matching hosts.
	Verify bool
}

// TLSConfig configures the transparent HTTPS inspection proxy.
type TLSConfig struct {
	// Bypass is a list of domain patterns (supports "*.suffix") to skip MITM.
	Bypass []string

	// VerifyUpstream verifies upstream TLS certificates (default true).
	VerifyUpstream *bool

	// InterceptedPorts lists ports on which TLS is intercepted (default [443]).
	InterceptedPorts []uint16

	// BlockQUIC blocks QUIC on intercepted ports to force TLS fallback.
	BlockQUIC *bool

	// CACert is the path to the interception CA certificate PEM file.
	CACert string

	// CAKey is the path to the interception CA private key PEM file.
	CAKey string

	// UpstreamCACerts is a list of paths to additional CA bundles trusted
	// for upstream verification.
	UpstreamCACerts []string

	// ScopedUpstreamCACerts is a list of host-scoped CA bundles trusted
	// only for matching upstream hosts.
	ScopedUpstreamCACerts []ScopedUpstreamCACert

	// ScopedVerifyUpstream is a list of host-scoped upstream verification
	// overrides.
	ScopedVerifyUpstream []ScopedVerifyUpstream
}

// networkPolicyFactory is the static-method surface shared with the other SDKs.
type networkPolicyFactory struct{}

// NetworkPolicy is the factory namespace for high-level network policies.
//
//	microsandbox.WithNetwork(microsandbox.NetworkPolicy.FromProfiles(
//		microsandbox.NetworkProfilePublic,
//		microsandbox.NetworkProfilePrivate,
//	))
var NetworkPolicy networkPolicyFactory

// None returns a NetworkConfig that blocks all network access.
func (networkPolicyFactory) None() *NetworkConfig {
	return &NetworkConfig{DefaultEgress: PolicyActionDeny, DefaultIngress: PolicyActionDeny}
}

// AllowAll returns a NetworkConfig that permits all network traffic.
func (networkPolicyFactory) AllowAll() *NetworkConfig {
	return &NetworkConfig{DefaultEgress: PolicyActionAllow, DefaultIngress: PolicyActionAllow}
}

// FromProfiles returns a canonical deny-by-default policy. Duplicate profiles
// are ignored, gateway DNS is added once, and group rules use fixed order.
// It panics if a profile is not one of the package-defined NetworkProfile
// constants. Use FromProfilesChecked when profiles come from runtime input.
func (networkPolicyFactory) FromProfiles(profiles ...NetworkProfile) *NetworkConfig {
	config, err := NetworkPolicy.FromProfilesChecked(profiles...)
	if err != nil {
		panic(err)
	}
	return config
}

// FromProfilesChecked returns a canonical deny-by-default policy. Duplicate
// profiles are ignored, gateway DNS is added once, and group rules use fixed
// order. It returns an error for an unknown profile instead of panicking,
// making it suitable for profiles parsed from JSON, configuration, or the
// environment.
func (networkPolicyFactory) FromProfilesChecked(profiles ...NetworkProfile) (*NetworkConfig, error) {
	requested := make(map[NetworkProfile]bool, len(profiles))
	for _, profile := range profiles {
		switch profile {
		case NetworkProfilePublic, NetworkProfilePrivate, NetworkProfileHost:
		default:
			return nil, fmt.Errorf("microsandbox: unknown network profile %q", profile)
		}
		requested[profile] = true
	}
	config := &NetworkConfig{DefaultEgress: PolicyActionDeny, DefaultIngress: PolicyActionAllow}
	if len(requested) == 0 {
		return config, nil
	}
	config.Rules = append(config.Rules, Rule.AllowDNS())
	for _, profile := range []NetworkProfile{
		NetworkProfilePublic,
		NetworkProfilePrivate,
		NetworkProfileHost,
	} {
		if requested[profile] {
			config.Rules = append(config.Rules, PolicyRule{
				Action:      PolicyActionAllow,
				Direction:   PolicyDirectionEgress,
				Destination: string(profile),
			})
		}
	}
	return config, nil
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

// SecretDefaults configures how a sandbox handles secret placeholders by default.
type SecretDefaults struct {
	// AllowPlaceholdersFor lists hosts that may receive unchanged placeholders.
	// An explicit per-secret blocking action overrides this permission.
	AllowPlaceholdersFor []string

	// ViolationAction sets what happens when a placeholder is blocked.
	// The zero value inherits the existing action, which defaults to block-and-log.
	ViolationAction ViolationAction
}

// SecretEntry configures a single credential that the network proxy
// substitutes at the transport layer. The value never reaches the guest VM.
type SecretEntry struct {
	// EnvVar is the environment variable name that holds the placeholder inside
	// the sandbox. It must be non-empty and cannot contain '=' or NUL; shell
	// identifier syntax is not required.
	EnvVar string

	// Value is the actual secret; it never crosses the FFI into the guest.
	Value string

	// Allow lists exact or wildcard hosts that may receive the real secret.
	Allow []string

	// Passthrough lists hosts that may receive the unchanged placeholder.
	Passthrough []string

	// Placeholder is the string used inside the sandbox in place of the secret.
	// Auto-generated from EnvVar when empty. Custom values must be non-empty,
	// at most 1024 bytes, and cannot contain NUL, CR, or LF.
	Placeholder string

	// RequireTLSIdentity requires a verified TLS identity before substituting.
	// Defaults to true when nil.
	RequireTLSIdentity *bool

	// Substitution selects request locations where the placeholder becomes the secret.
	Substitution SecretSubstitution

	// ViolationAction overrides the sandbox-level blocking action for this secret.
	ViolationAction ViolationAction
}

// SecretSubstitution selects request locations where substitution is enabled.
type SecretSubstitution struct {
	Headers *bool
	// HeaderFields restricts header substitution to these field names when
	// non-empty (for example, []string{"authorization"}). Prefer this over
	// substituting in every header: an untrusted guest can otherwise place the
	// placeholder in a header the upstream host reflects back and read the
	// real secret. An empty slice allows every header field.
	HeaderFields []string
	Query        bool
	Body         bool
}

// SecretEnvOptions tunes Secret.Env beyond the required envVar and value.
type SecretEnvOptions struct {
	Allow []string
	// AllowPlaceholderFor lists hosts that may receive the unchanged placeholder
	// where substitution does not apply. Combined with Passthrough when both are set.
	AllowPlaceholderFor []string
	// Deprecated: use AllowPlaceholderFor instead.
	Passthrough        []string
	Placeholder        string
	RequireTLSIdentity *bool
	Substitution       SecretSubstitution
	ViolationAction    ViolationAction
}

// secretFactory is the factory namespace matching Node's `Secret.env(...)` and
// Python's `Secret.env(...)`. Invoke through the package-level Secret value.
type secretFactory struct{}

// Secret is the factory namespace for creating SecretEntry values.
//
//	microsandbox.Secret.Env("OPENAI_API_KEY",
//	    os.Getenv("OPENAI_API_KEY"),
//	    microsandbox.SecretEnvOptions{Allow: []string{"api.openai.com"}},
//	)
var Secret secretFactory

// Env returns a SecretEntry bound to an environment variable. Pass an empty
// SecretEnvOptions{} if no additional tuning is needed.
func (secretFactory) Env(envVar, value string, opts SecretEnvOptions) SecretEntry {
	placeholderHosts := append([]string(nil), opts.AllowPlaceholderFor...)
	placeholderHosts = append(placeholderHosts, opts.Passthrough...)
	return SecretEntry{
		EnvVar:             envVar,
		Value:              value,
		Allow:              opts.Allow,
		Passthrough:        placeholderHosts,
		Placeholder:        opts.Placeholder,
		RequireTLSIdentity: opts.RequireTLSIdentity,
		Substitution:       opts.Substitution,
		ViolationAction:    opts.ViolationAction,
	}
}

// ---------------------------------------------------------------------------
// Patches
// ---------------------------------------------------------------------------

// PatchConfig represents a single rootfs modification applied before boot.
type PatchConfig struct {
	Kind    PatchKind
	Path    string
	Content string
	Mode    *uint32
	Replace bool
	Src     string
	Dst     string
	Target  string
	Link    string
}

// PatchOptions tunes Patch factory methods that accept a mode and replace flag.
type PatchOptions struct {
	Mode    *uint32
	Replace bool
}

// patchFactory is the factory namespace matching Node's Patch class and
// Python's Patch class. Invoke through the package-level Patch value.
type patchFactory struct{}

// Patch is the factory namespace for constructing PatchConfig values.
//
//	microsandbox.WithPatches(
//	    microsandbox.Patch.Text("/etc/greeting.txt", "Hello!\n", microsandbox.PatchOptions{}),
//	    microsandbox.Patch.Mkdir("/app", microsandbox.PatchOptions{}),
//	)
var Patch patchFactory

// Text writes text to a file, creating or replacing it.
func (patchFactory) Text(path, content string, opts PatchOptions) PatchConfig {
	return PatchConfig{Kind: PatchKindText, Path: path, Content: content, Mode: opts.Mode, Replace: opts.Replace}
}

// Append appends text to an existing file.
func (patchFactory) Append(path, content string) PatchConfig {
	return PatchConfig{Kind: PatchKindAppend, Path: path, Content: content}
}

// Mkdir creates a directory (idempotent). Only opts.Mode is used; Replace is
// ignored.
func (patchFactory) Mkdir(path string, opts PatchOptions) PatchConfig {
	return PatchConfig{Kind: PatchKindMkdir, Path: path, Mode: opts.Mode}
}

// Remove removes a file or directory (idempotent).
func (patchFactory) Remove(path string) PatchConfig {
	return PatchConfig{Kind: PatchKindRemove, Path: path}
}

// Symlink creates a symlink from link → target. Only opts.Replace is used.
func (patchFactory) Symlink(target, link string, opts PatchOptions) PatchConfig {
	return PatchConfig{Kind: PatchKindSymlink, Target: target, Link: link, Replace: opts.Replace}
}

// CopyFile copies a host file into the rootfs.
func (patchFactory) CopyFile(src, dst string, opts PatchOptions) PatchConfig {
	return PatchConfig{Kind: PatchKindCopyFile, Src: src, Dst: dst, Mode: opts.Mode, Replace: opts.Replace}
}

// CopyDir copies a host directory into the rootfs. Only opts.Replace is used.
func (patchFactory) CopyDir(src, dst string, opts PatchOptions) PatchConfig {
	return PatchConfig{Kind: PatchKindCopyDir, Src: src, Dst: dst, Replace: opts.Replace}
}

// ---------------------------------------------------------------------------
// Exec options
// ---------------------------------------------------------------------------

// ExecConfig configures a single Exec or ExecStream call. Callers typically
// set fields via WithExecCwd and WithExecTimeout functional options; it is
// exported for parity with the other SDKs' ExecConfig types.
type ExecConfig struct {
	Cwd       string
	Timeout   time.Duration
	StdinPipe bool
	TTY       bool
	User      string
	Env       map[string]string
	// StdinBytes supplies fixed input and closes stdin after it is written.
	// A nil slice means unset; an empty non-nil slice supplies empty input.
	StdinBytes []byte
	// Rlimits apply to this command. The slice is copied by WithExecRlimits;
	// direct literals are validated before dispatch.
	Rlimits []Rlimit
}

// ExecOption is a functional option for Exec.
type ExecOption func(*ExecConfig)

// WithExecCwd sets the working directory for a single command.
func WithExecCwd(path string) ExecOption {
	return func(o *ExecConfig) { o.Cwd = path }
}

// WithExecTimeout sets a per-command timeout. When exceeded, the guest
// terminates the process and the call returns an error with
// Kind==ErrExecTimeout.
func WithExecTimeout(d time.Duration) ExecOption {
	return func(o *ExecConfig) { o.Timeout = d }
}

// WithExecStdinPipe enables a stdin pipe for the exec session, allowing data
// to be written to the process via ExecHandle.TakeStdin.
func WithExecStdinPipe() ExecOption {
	return func(o *ExecConfig) {
		o.StdinPipe = true
		o.StdinBytes = nil
	}
}

// WithExecStdinBytes supplies fixed stdin bytes and closes stdin after they are
// written. The slice is copied. It is mutually exclusive with
// WithExecStdinPipe; the last stdin option applied wins.
func WithExecStdinBytes(data []byte) ExecOption {
	bytes := append([]byte{}, data...)
	return func(o *ExecConfig) {
		o.StdinBytes = bytes
		o.StdinPipe = false
	}
}

// WithExecTTY controls whether the command runs inside a pseudo-terminal.
// Enable it for interactive programs such as shells, editors, and top.
func WithExecTTY(enabled bool) ExecOption {
	return func(o *ExecConfig) { o.TTY = enabled }
}

// WithExecUser sets the user to run the command as (UID or name).
func WithExecUser(user string) ExecOption {
	return func(o *ExecConfig) { o.User = user }
}

// WithExecEnv adds per-command environment variables. Called repeatedly, maps
// merge; later keys overwrite earlier ones.
func WithExecEnv(env map[string]string) ExecOption {
	return func(o *ExecConfig) {
		if o.Env == nil {
			o.Env = make(map[string]string, len(env))
		}
		for k, v := range env {
			o.Env[k] = v
		}
	}
}

// WithExecRlimits sets resource limits for this command. The slice is copied
// and replaces any previously configured exec limits.
func WithExecRlimits(limits ...Rlimit) ExecOption {
	copy := append([]Rlimit(nil), limits...)
	return func(o *ExecConfig) { o.Rlimits = copy }
}

// ---------------------------------------------------------------------------
// Attach options
// ---------------------------------------------------------------------------

// AttachConfig configures a single AttachWith call. Callers typically set
// fields via the WithAttach* functional options; it is exported for parity
// with the other SDKs' attach option types.
type AttachConfig struct {
	Cwd        string
	User       string
	Env        map[string]string
	DetachKeys string
	Rlimits    []Rlimit
}

// AttachOption is a functional option for AttachWith.
type AttachOption func(*AttachConfig)

// WithAttachCwd sets the working directory for the attached session.
func WithAttachCwd(path string) AttachOption {
	return func(o *AttachConfig) { o.Cwd = path }
}

// WithAttachUser sets the user to run the attached session as (UID or name).
func WithAttachUser(user string) AttachOption {
	return func(o *AttachConfig) { o.User = user }
}

// WithAttachEnv adds environment variables for the attached session. Called
// repeatedly, maps merge; later keys overwrite earlier ones.
func WithAttachEnv(env map[string]string) AttachOption {
	return func(o *AttachConfig) {
		if o.Env == nil {
			o.Env = make(map[string]string, len(env))
		}
		for k, v := range env {
			o.Env[k] = v
		}
	}
}

// WithAttachDetachKeys sets the detach key sequence. Uses Docker-style syntax:
// "ctrl-]" (the default), "ctrl-p,ctrl-q", or a single character like "q".
func WithAttachDetachKeys(keys string) AttachOption {
	return func(o *AttachConfig) { o.DetachKeys = keys }
}

// WithAttachRlimits sets resource limits for this attached session. The slice
// is copied.
func WithAttachRlimits(limits ...Rlimit) AttachOption {
	copy := append([]Rlimit(nil), limits...)
	return func(o *AttachConfig) { o.Rlimits = copy }
}

// validateAttachConfig rejects unknown resources and inverted ranges.
func validateAttachConfig(config AttachConfig) error {
	return validateRlimits(config.Rlimits)
}

// ---------------------------------------------------------------------------
// Mounts
// ---------------------------------------------------------------------------

// MountConfig describes how a host path, named volume, tmpfs, or disk image
// is mounted into the sandbox at a guest path. Construct via the Mount factory:
//
//	microsandbox.Mount.Named("my-data", microsandbox.MountOptions{})
//	microsandbox.Mount.Bind("/host/path", microsandbox.MountOptions{Readonly: true})
//	microsandbox.Mount.Tmpfs(microsandbox.TmpfsOptions{SizeMiB: 256})
//	microsandbox.Mount.Disk("/host/data.img", microsandbox.DiskOptions{Format: "raw"})
//
// Use the factory rather than constructing the struct directly: it enforces
// the mutually-exclusive kinds (bind / named / tmpfs / disk).
type MountConfig struct {
	// kind is the discriminator. Exposed via Kind() for callers that need
	// to introspect; setting fields below directly is discouraged.
	kind MountKind

	Bind      string
	Named     string
	NamedMode NamedVolumeMode
	NamedKind VolumeKind
	Owned     string
	QuotaMiB  uint32
	Tmpfs     bool
	Disk      string
	Format    string
	Fstype    string
	Readonly  bool
	Noexec    bool
	Nosuid    bool
	Nodev     bool
	SizeMiB   uint32

	// StatVirtualization is the per-mount stat-virtualization policy. Only
	// meaningful for Bind and Named mounts. Zero value preserves the
	// conservative default (Strict).
	StatVirtualization StatVirtualization

	// HostPermissions is the per-mount host-permission propagation policy.
	// Only meaningful for Bind and Named mounts. Zero value preserves the
	// conservative default (Private).
	HostPermissions HostPermissions

	// Owner, when set, pins the guest owner presented for host files under this
	// mount that carry no per-file stat override. Only meaningful for Bind and
	// Named mounts. Nil keeps the runtime's fallback owner.
	Owner *MountOwner
}

// MountOwner pins the guest owner presented for host files under a bind or named
// mount that carry no per-file stat override (host-created files). Both fields
// are required together; because uid 0 (root) is a valid value, this is passed
// by pointer so that "unset" is distinct from "root".
type MountOwner struct {
	UID uint32
	GID uint32
}

// MountKind discriminates between the mount flavours.
type MountKind uint8

const (
	// MountKindBind is a host bind mount.
	MountKindBind MountKind = iota + 1
	// MountKindNamed is a named persistent volume.
	MountKindNamed
	// MountKindTmpfs is an in-memory tmpfs.
	MountKindTmpfs
	// MountKindDisk is a host disk image (raw / qcow2 / ...).
	MountKindDisk
	// MountKindOwned is storage removed with its sandbox.
	MountKindOwned
)

// Kind reports which flavour of mount this is.
func (m MountConfig) Kind() MountKind { return m.kind }

// MountOptions tunes bind and named mount factories.
//
// StatVirtualization and HostPermissions are virtiofs-only and rejected at
// build time if combined with a tmpfs or disk-image mount. The zero values
// preserve the conservative defaults (Strict + Private).
type MountOptions struct {
	Readonly           bool
	Noexec             bool
	Nosuid             bool
	Nodev              bool
	StatVirtualization StatVirtualization
	HostPermissions    HostPermissions
	// Owner pins the guest owner presented for host files under this mount that
	// carry no per-file stat override. Bind and Named mounts only. Nil keeps the
	// runtime's fallback owner.
	Owner *MountOwner
	// QuotaMiB sets a guest-write quota for a bind mount, bounding how much
	// the guest may add beyond the host directory's existing contents. Zero
	// keeps the runtime's protective default. Bind mounts only; named volume
	// quotas go through NamedVolumeOptions.QuotaMiB instead.
	QuotaMiB uint32
}

// NamedVolumeMode selects how a sandbox acquires a named volume.
type NamedVolumeMode string

const (
	NamedVolumeExisting     NamedVolumeMode = "existing"
	NamedVolumeCreate       NamedVolumeMode = "create"
	NamedVolumeEnsureExists NamedVolumeMode = "ensure-exists"
)

// NamedVolumeOptions tunes sandbox-time named volume provisioning.
type NamedVolumeOptions struct {
	Mode     NamedVolumeMode // The zero value uses an existing volume.
	Kind     VolumeKind      // The zero value selects directory storage.
	SizeMiB  uint32
	QuotaMiB uint32
}

// OwnedVolumeOptions configures storage allocated for one sandbox. It survives
// stop/start and is removed with that sandbox. The default kind is a directory.
type OwnedVolumeOptions struct {
	Kind     VolumeKind
	SizeMiB  uint32 // Required positive capacity for disk storage.
	QuotaMiB uint32 // Directory quota; zero leaves the quota unset.
	Readonly bool
	Noexec   bool
	Nosuid   bool
	Nodev    bool
	// Metadata policies and Owner apply only to directory storage.
	StatVirtualization StatVirtualization
	HostPermissions    HostPermissions
	Owner              *MountOwner
}

// TmpfsOptions tunes the Tmpfs factory.
type TmpfsOptions struct {
	SizeMiB  uint32
	Readonly bool
	Noexec   bool
	Nosuid   bool
	Nodev    bool
}

// DiskOptions tunes the Disk factory.
type DiskOptions struct {
	// Format hint ("raw", "qcow2"). Optional; the runtime can usually probe.
	Format string
	// Fstype hint ("ext4", "xfs"). Optional.
	Fstype   string
	Readonly bool
	Noexec   bool
	Nosuid   bool
	Nodev    bool
}

// mountFactory is the factory namespace for constructing MountConfig values.
// Invoke through the package-level Mount value.
type mountFactory struct{}

// Mount is the factory namespace for volume mount configurations.
//
//	microsandbox.WithMounts(map[string]microsandbox.MountConfig{
//	    "/data": microsandbox.Mount.Named("my-vol", microsandbox.MountOptions{}),
//	    "/tmp":  microsandbox.Mount.Tmpfs(microsandbox.TmpfsOptions{SizeMiB: 256}),
//	})
var Mount mountFactory

// Bind returns a MountConfig that bind-mounts a host directory into the sandbox.
func (mountFactory) Bind(hostPath string, opts MountOptions) MountConfig {
	return MountConfig{
		kind:               MountKindBind,
		Bind:               hostPath,
		Readonly:           opts.Readonly,
		Noexec:             opts.Noexec,
		Nosuid:             opts.Nosuid,
		Nodev:              opts.Nodev,
		StatVirtualization: opts.StatVirtualization,
		HostPermissions:    opts.HostPermissions,
		Owner:              opts.Owner,
		QuotaMiB:           opts.QuotaMiB,
	}
}

// Named returns a MountConfig that mounts a named persistent volume.
func (mountFactory) Named(name string, opts MountOptions) MountConfig {
	return MountConfig{
		kind:               MountKindNamed,
		Named:              name,
		Readonly:           opts.Readonly,
		Noexec:             opts.Noexec,
		Nosuid:             opts.Nosuid,
		Nodev:              opts.Nodev,
		StatVirtualization: opts.StatVirtualization,
		HostPermissions:    opts.HostPermissions,
		Owner:              opts.Owner,
	}
}

// NamedWith returns a MountConfig that mounts a named persistent volume with
// explicit creation behavior.
func (mountFactory) NamedWith(name string, opts MountOptions, namedOpts NamedVolumeOptions) MountConfig {
	return MountConfig{
		kind:               MountKindNamed,
		Named:              name,
		NamedMode:          namedOpts.Mode,
		NamedKind:          namedOpts.Kind,
		SizeMiB:            namedOpts.SizeMiB,
		QuotaMiB:           namedOpts.QuotaMiB,
		Readonly:           opts.Readonly,
		Noexec:             opts.Noexec,
		Nosuid:             opts.Nosuid,
		Nodev:              opts.Nodev,
		StatVirtualization: opts.StatVirtualization,
		HostPermissions:    opts.HostPermissions,
		Owner:              opts.Owner,
	}
}

// Owned returns a mount whose storage is allocated once and removed with the
// sandbox. No separately named volume is created or shared.
func (mountFactory) Owned(opts OwnedVolumeOptions) MountConfig {
	kind := opts.Kind
	if kind == "" {
		kind = VolumeKindDir
	}
	return MountConfig{
		kind: MountKindOwned, Owned: string(kind),
		SizeMiB: opts.SizeMiB, QuotaMiB: opts.QuotaMiB,
		Readonly: opts.Readonly, Noexec: opts.Noexec, Nosuid: opts.Nosuid, Nodev: opts.Nodev,
		StatVirtualization: opts.StatVirtualization,
		HostPermissions:    opts.HostPermissions, Owner: opts.Owner,
	}
}

// Tmpfs returns a MountConfig that mounts an ephemeral in-memory filesystem.
func (mountFactory) Tmpfs(opts TmpfsOptions) MountConfig {
	return MountConfig{
		kind:     MountKindTmpfs,
		Tmpfs:    true,
		SizeMiB:  opts.SizeMiB,
		Readonly: opts.Readonly,
		Noexec:   opts.Noexec,
		Nosuid:   opts.Nosuid,
		Nodev:    opts.Nodev,
	}
}

// Disk mounts a host disk image at the given guest path.
func (mountFactory) Disk(hostPath string, opts DiskOptions) MountConfig {
	return MountConfig{
		kind:     MountKindDisk,
		Disk:     hostPath,
		Format:   opts.Format,
		Fstype:   opts.Fstype,
		Readonly: opts.Readonly,
		Noexec:   opts.Noexec,
		Nosuid:   opts.Nosuid,
		Nodev:    opts.Nodev,
	}
}

// WithMounts adds volume mount configurations keyed by guest path.
// Called multiple times, the maps merge; later entries overwrite earlier ones
// for the same guest path.
func WithMounts(mounts map[string]MountConfig) SandboxOption {
	return func(o *SandboxConfig) {
		if o.Volumes == nil {
			o.Volumes = make(map[string]MountConfig, len(mounts))
		}
		for k, v := range mounts {
			o.Volumes[k] = v
		}
	}
}

// ---------------------------------------------------------------------------
// Volume options
// ---------------------------------------------------------------------------

// VolumeConfig holds configuration for a named volume.
type VolumeConfig struct {
	QuotaMiB uint32
	Kind     VolumeKind
	SizeMiB  uint32
	Labels   map[string]string
}

// VolumeKind describes the storage backing for a named volume.
type VolumeKind string

const (
	// VolumeKindDir creates a directory-backed named volume.
	VolumeKindDir VolumeKind = "dir"

	// VolumeKindDisk creates a raw ext4 disk-backed named volume.
	VolumeKindDisk VolumeKind = "disk"
)

// VolumeOption is a functional option for CreateVolume.
type VolumeOption func(*VolumeConfig)

// WithVolumeKind selects the storage backing for a named volume.
func WithVolumeKind(kind VolumeKind) VolumeOption {
	return func(o *VolumeConfig) { o.Kind = kind }
}

// WithVolumeSize sets disk volume capacity in MiB.
func WithVolumeSize(mebibytes uint32) VolumeOption {
	return func(o *VolumeConfig) { o.SizeMiB = mebibytes }
}

// WithVolumeQuota sets the volume's quota in MiB. Zero means unlimited.
func WithVolumeQuota(mebibytes uint32) VolumeOption {
	return func(o *VolumeConfig) { o.QuotaMiB = mebibytes }
}

// WithVolumeLabels attaches key-value labels to the volume. Multiple calls
// merge; later entries overwrite earlier ones for the same key.
func WithVolumeLabels(labels map[string]string) VolumeOption {
	return func(o *VolumeConfig) {
		if o.Labels == nil {
			o.Labels = make(map[string]string, len(labels))
		}
		for k, v := range labels {
			o.Labels[k] = v
		}
	}
}
