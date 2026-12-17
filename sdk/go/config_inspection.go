package microsandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
)

// SandboxConfigInspection is a fresh persisted observation, not creation input
// or a guarantee that the running VM has applied these settings. Paths in
// Unavailable and Redacted use the wire's snake_case field names.
type SandboxConfigInspection struct {
	Kind        string                `json:"kind"`
	Name        string                `json:"name"`
	Spec        SandboxInspectionSpec `json:"spec"`
	Unavailable []string              `json:"unavailable"`
	Redacted    []string              `json:"redacted"`
}

// SandboxInspectionSpec preserves backend-specific source and network views.
// Image is a local tagged source, a remote OCI string, or JSON null for an
// unavailable remote non-OCI source. It must not be reused as creation input.
type SandboxInspectionSpec struct {
	Name      string                    `json:"name,omitempty"`
	Image     json.RawMessage           `json:"image"`
	Resources SandboxResourceInspection `json:"resources"`
	Runtime   SandboxRuntimeInspection  `json:"runtime"`
	Env       []SandboxInspectionEnv    `json:"env"`
	Labels    map[string]string         `json:"labels"`
	// Deprecated: use RlimitValues.
	Rlimits           []map[string]any `json:"rlimits"`
	rlimits           []Rlimit
	Lifecycle         map[string]any   `json:"lifecycle"`
	Mounts            []map[string]any `json:"mounts"`
	Network           map[string]any   `json:"network"`
	Init              json.RawMessage  `json:"init,omitempty"`
	Patches           []map[string]any `json:"patches,omitempty"`
	SecurityProfile   *string          `json:"security_profile,omitempty"`
	Vsock             map[string]any   `json:"vsock,omitempty"`
	DeploymentProfile *string          `json:"deployment_profile,omitempty"`
	PullPolicy        *PullPolicy      `json:"pull_policy,omitempty"`
}

// SandboxResourceInspection distinguishes local cpus from remote vcpus and
// uses pointers so unavailable capacity is not presented as a zero allocation.
type SandboxResourceInspection struct {
	CPUPlacement     *string `json:"cpu_placement,omitempty"`
	PlacementProfile *string `json:"placement_profile,omitempty"`
	THP              *string `json:"thp,omitempty"`
	NestedVirt       *bool   `json:"nested_virt,omitempty"`
	CPUs             *uint8  `json:"cpus,omitempty"`
	VCPUs            *uint8  `json:"vcpus,omitempty"`
	MemoryMiB        uint32  `json:"memory_mib"`
	DiskSizeMiB      *uint32 `json:"disk_size_mib,omitempty"`
	MaxCPUs          *uint8  `json:"max_cpus,omitempty"`
	MaxMemoryMiB     *uint32 `json:"max_memory_mib,omitempty"`
}

// SandboxRuntimeInspection contains execution settings observed at the backend.
// Nil pointers/slices represent unset values, not invented SDK defaults.
type SandboxRuntimeInspection struct {
	Workdir                 *string           `json:"workdir"`
	Shell                   *string           `json:"shell"`
	Scripts                 map[string]string `json:"scripts"`
	Entrypoint              []string          `json:"entrypoint"`
	Cmd                     []string          `json:"cmd"`
	Hostname                *string           `json:"hostname"`
	User                    *string           `json:"user"`
	LogLevel                *LogLevel         `json:"log_level"`
	MetricsSampleIntervalMs *uint64           `json:"metrics_sample_interval_ms"`
	DisableMetricsSample    bool              `json:"disable_metrics_sample"`
	GuestClock              *string           `json:"guest_clock,omitempty"`
}

// SandboxInspectionEnv is a persisted guest environment entry.
type SandboxInspectionEnv struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RlimitValues decodes the persisted rlimit maps into typed values. It returns
// an error for a malformed entry or unknown resource name.
func (s SandboxInspectionSpec) RlimitValues() ([]Rlimit, error) {
	if s.rlimits != nil {
		return append([]Rlimit(nil), s.rlimits...), nil
	}
	limits := make([]Rlimit, 0, len(s.Rlimits))
	for _, raw := range s.Rlimits {
		resourceName, _ := raw["resource"].(string)
		resource, okResource := normalizeRlimitResource(resourceName)
		soft, okSoft := numberToUint64(raw["soft"])
		hard, okHard := numberToUint64(raw["hard"])
		if !okResource || !okSoft || !okHard {
			return nil, &Error{Kind: ErrInvalidConfig, Message: "malformed inspected rlimit entry"}
		}
		limits = append(limits, Rlimit{Resource: resource, Soft: soft, Hard: hard})
	}
	if err := validateRlimits(limits); err != nil {
		return nil, err
	}
	return limits, nil
}

// decodeInspectedRlimits captures rlimit integers exactly from a config-inspection
// response, avoiding the precision loss of decoding into map[string]any.
func decodeInspectedRlimits(raw []byte) ([]Rlimit, error) {
	var envelope struct {
		Spec struct {
			Rlimits []struct {
				Resource string      `json:"resource"`
				Soft     json.Number `json:"soft"`
				Hard     json.Number `json:"hard"`
			} `json:"rlimits"`
		} `json:"spec"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&envelope); err != nil {
		return nil, err
	}
	limits := make([]Rlimit, 0, len(envelope.Spec.Rlimits))
	for _, entry := range envelope.Spec.Rlimits {
		resource, ok := normalizeRlimitResource(entry.Resource)
		if !ok {
			return nil, &Error{Kind: ErrInvalidConfig, Message: fmt.Sprintf("unknown rlimit resource %q", entry.Resource)}
		}
		soft, err := strconv.ParseUint(entry.Soft.String(), 10, 64)
		if err != nil {
			return nil, &Error{Kind: ErrInvalidConfig, Message: "malformed inspected rlimit soft value"}
		}
		hard, err := strconv.ParseUint(entry.Hard.String(), 10, 64)
		if err != nil {
			return nil, &Error{Kind: ErrInvalidConfig, Message: "malformed inspected rlimit hard value"}
		}
		limits = append(limits, Rlimit{
			Resource: resource,
			Soft:     soft,
			Hard:     hard,
		})
	}
	if err := validateRlimits(limits); err != nil {
		return nil, err
	}
	return limits, nil
}

// numberToUint64 converts an already-decoded JSON number without losing
// precision. Floats beyond 2^53 are rejected because they are no longer exact.
func numberToUint64(value any) (uint64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseUint(number.String(), 10, 64)
		return parsed, err == nil
	case uint64:
		return number, true
	case int:
		if number < 0 {
			return 0, false
		}
		return uint64(number), true
	case int64:
		if number < 0 {
			return 0, false
		}
		return uint64(number), true
	case float64:
		if number < 0 || math.Trunc(number) != number || number > 1<<53 {
			return 0, false
		}
		return uint64(number), true
	default:
		return 0, false
	}
}
