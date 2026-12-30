package microsandbox

import (
	"fmt"
	"strings"
)

// RlimitResource names a POSIX resource limit. Values match the lowercase
// spelling used by the other SDKs.
type RlimitResource string

const (
	// RlimitCPU caps CPU time in seconds (RLIMIT_CPU).
	RlimitCPU RlimitResource = "cpu"
	// RlimitFsize caps file size in bytes (RLIMIT_FSIZE).
	RlimitFsize RlimitResource = "fsize"
	// RlimitData caps the data segment size (RLIMIT_DATA).
	RlimitData RlimitResource = "data"
	// RlimitStack caps the stack size (RLIMIT_STACK).
	RlimitStack RlimitResource = "stack"
	// RlimitCore caps core file size (RLIMIT_CORE).
	RlimitCore RlimitResource = "core"
	// RlimitRSS caps resident set size (RLIMIT_RSS).
	RlimitRSS RlimitResource = "rss"
	// RlimitNproc caps the number of processes (RLIMIT_NPROC).
	RlimitNproc RlimitResource = "nproc"
	// RlimitNofile caps open file descriptors (RLIMIT_NOFILE).
	RlimitNofile RlimitResource = "nofile"
	// RlimitMemlock caps locked memory (RLIMIT_MEMLOCK).
	RlimitMemlock RlimitResource = "memlock"
	// RlimitAS caps address space size (RLIMIT_AS).
	RlimitAS RlimitResource = "as"
	// RlimitLocks caps file locks (RLIMIT_LOCKS).
	RlimitLocks RlimitResource = "locks"
	// RlimitSigpending caps pending signals (RLIMIT_SIGPENDING).
	RlimitSigpending RlimitResource = "sigpending"
	// RlimitMsgqueue caps POSIX message queue bytes (RLIMIT_MSGQUEUE).
	RlimitMsgqueue RlimitResource = "msgqueue"
	// RlimitNice caps nice priority (RLIMIT_NICE).
	RlimitNice RlimitResource = "nice"
	// RlimitRtprio caps real-time priority (RLIMIT_RTPRIO).
	RlimitRtprio RlimitResource = "rtprio"
	// RlimitRttime caps real-time timeout (RLIMIT_RTTIME).
	RlimitRttime RlimitResource = "rttime"
)

// Rlimit is one resource limit. Soft must not exceed Hard.
type Rlimit struct {
	Resource RlimitResource `json:"resource"`
	Soft     uint64         `json:"soft"`
	Hard     uint64         `json:"hard"`
}

func validRlimitResource(resource RlimitResource) bool {
	switch RlimitResource(strings.ToLower(string(resource))) {
	case RlimitCPU, RlimitFsize, RlimitData, RlimitStack, RlimitCore, RlimitRSS,
		RlimitNproc, RlimitNofile, RlimitMemlock, RlimitAS, RlimitLocks,
		RlimitSigpending, RlimitMsgqueue, RlimitNice, RlimitRtprio, RlimitRttime:
		return true
	default:
		return false
	}
}

// normalizeRlimitResource maps the core persistence spelling (PascalCase) and
// any other casing onto the public lowercase spelling.
func normalizeRlimitResource(raw string) (RlimitResource, bool) {
	resource := RlimitResource(strings.ToLower(raw))
	if !validRlimitResource(resource) {
		return "", false
	}
	return resource, true
}

// validateRlimits rejects unknown resources and inverted soft/hard ranges.
func validateRlimits(limits []Rlimit) error {
	for _, limit := range limits {
		if !validRlimitResource(limit.Resource) {
			return &Error{
				Kind:    ErrInvalidConfig,
				Message: fmt.Sprintf("unknown rlimit resource %q", limit.Resource),
			}
		}
		if limit.Soft > limit.Hard {
			return &Error{
				Kind:    ErrInvalidConfig,
				Message: fmt.Sprintf("rlimit %s: soft (%d) must not exceed hard (%d)", limit.Resource, limit.Soft, limit.Hard),
			}
		}
	}
	return nil
}
