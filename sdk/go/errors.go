package microsandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// ErrorKind identifies the specific type of microsandbox error.
//
// The set of kinds is aligned with the Node.js and Python SDKs so that
// portable code written against one SDK compiles against another. Some
// kinds are reserved for error paths that the current Rust runtime does
// not yet emit; switch statements should include a default case.
type ErrorKind int

const (
	// ErrUnknown is the fallback when the Rust side reports a kind this
	// version of the SDK does not recognize.
	ErrUnknown ErrorKind = iota

	// ErrSandboxNotFound indicates the requested sandbox does not exist.
	ErrSandboxNotFound

	// ErrSandboxNotRunning indicates the sandbox exists but is not running.
	// Reserved for future use; currently surfaces as ErrInternal.
	ErrSandboxNotRunning

	// ErrSandboxAlreadyExists indicates a sandbox with the given name
	// already exists. Returned by CreateSandbox when the name is taken
	// and WithReplace was not set, and by CreateSandbox with WithReplace
	// when a live in-process Sandbox handle for that name is still held.
	ErrSandboxAlreadyExists

	// ErrSandboxStillRunning indicates a sandbox cannot be removed while
	// it is still running.
	ErrSandboxStillRunning

	// ErrVolumeNotFound indicates the requested volume does not exist.
	ErrVolumeNotFound

	// ErrVolumeAlreadyExists indicates a volume with the given name
	// already exists.
	ErrVolumeAlreadyExists

	// ErrExecTimeout indicates a command execution exceeded its timeout.
	ErrExecTimeout

	// ErrExecFailed indicates a command failed for a reason other than a
	// timeout or non-zero exit (e.g. the guest agent dropped the request).
	// Reserved for future use; currently surfaces as ErrInternal.
	ErrExecFailed

	// ErrFilesystem indicates a filesystem operation inside the sandbox
	// failed (e.g. read/write/list returned an error from the guest).
	ErrFilesystem

	// ErrPathNotFound indicates a sandbox filesystem path does not exist.
	// Reserved for future use; currently surfaces as ErrFilesystem.
	ErrPathNotFound

	// ErrImageNotFound indicates the OCI image reference could not be
	// resolved.
	ErrImageNotFound

	// ErrImageInUse indicates the image cannot be removed because one or
	// more sandboxes are still referencing it.
	ErrImageInUse

	// ErrImagePullFailed indicates an image pull failed after resolution
	// succeeded. Reserved for future use; currently surfaces as
	// ErrImageNotFound.
	ErrImagePullFailed

	// ErrSnapshotNotFound indicates the requested snapshot artifact or index
	// entry does not exist.
	ErrSnapshotNotFound

	// ErrSnapshotAlreadyExists indicates a snapshot destination already exists.
	ErrSnapshotAlreadyExists

	// ErrSnapshotSandboxRunning indicates snapshotting was requested for a
	// sandbox that is still running.
	ErrSnapshotSandboxRunning

	// ErrSnapshotImageMissing indicates the image pinned by a snapshot is not
	// present in the local cache.
	ErrSnapshotImageMissing

	// ErrSnapshotIntegrity indicates snapshot verification failed.
	ErrSnapshotIntegrity

	// ErrSnapshotMigration indicates an adjacent-release snapshot migration is blocked.
	ErrSnapshotMigration

	// ErrPatchFailed indicates a rootfs patch could not be applied before
	// the VM booted.
	ErrPatchFailed

	// ErrNetworkPolicy indicates a network policy configuration or
	// runtime violation. Reserved for future use; currently surfaces as
	// ErrInvalidConfig.
	ErrNetworkPolicy

	// ErrSecretViolation indicates a secret was sent to a disallowed host.
	// Reserved for future use; currently surfaces as ErrInternal.
	ErrSecretViolation

	// ErrTLS indicates a TLS interception error. Reserved for future use;
	// currently surfaces as ErrInternal.
	ErrTLS

	// ErrIO indicates a host-side I/O error.
	ErrIO

	// ErrInvalidConfig indicates the sandbox or volume configuration was
	// rejected by the runtime.
	ErrInvalidConfig

	// ErrInvalidArgument indicates a malformed argument was passed across
	// the FFI boundary (typically an SDK bug or a caller passing bad JSON).
	ErrInvalidArgument

	// ErrInvalidHandle indicates a handle (a sandbox, Service, job or other
	// native object) is stale, closed, or was never valid.
	ErrInvalidHandle

	// ErrBufferTooSmall indicates the FFI response exceeded the fixed
	// output buffer. For file reads, stream instead.
	ErrBufferTooSmall

	// ErrCancelled indicates the operation was cancelled by the caller's
	// context before the Rust runtime completed it.
	ErrCancelled

	// ErrLibraryNotLoaded indicates the microsandbox library has not been
	// loaded. SDK operations load the embedded FFI library automatically.
	ErrLibraryNotLoaded

	// ErrMetricsDisabled indicates metrics sampling is disabled for this sandbox.
	ErrMetricsDisabled

	// ErrMetricsUnavailable indicates metrics have no current sample for this sandbox.
	ErrMetricsUnavailable

	// ErrUnsupportedOperation indicates that the selected backend or sandbox
	// runtime does not provide the requested operation.
	ErrUnsupportedOperation

	// ErrInternal is every other error from the runtime.
	ErrInternal

	// ErrNoDefaultCommand indicates that neither the effective entrypoint nor CMD is executable.
	ErrNoDefaultCommand

	// ErrSandboxReplaced indicates that a receiver's name now refers to a
	// different persisted sandbox identity.
	ErrSandboxReplaced

	// ErrSnapshotSourceRecovery indicates capture succeeded but source recovery failed.
	ErrSnapshotSourceRecovery

	// ErrStopTimeout indicates graceful shutdown exceeded its budget without requesting a kill.
	ErrStopTimeout
	// ErrRuntimeNotInstalled indicates no runtime pair resolves.
	ErrRuntimeNotInstalled
	// ErrRuntimeIncomplete indicates a partial or invalid explicitly selected runtime.
	ErrRuntimeIncomplete
	// ErrSandboxStopTimedOut indicates graceful shutdown was not observed
	// before the SDK's deadline and may still complete asynchronously.
	ErrSandboxStopTimedOut

	// ErrModificationNotConfirmed indicates a Cloud change did not complete as
	// asked: it may be saved without being in effect on the running sandbox, or
	// its result is unknown. The message says whether sending the same change
	// again retries it.
	ErrModificationNotConfirmed
	// ErrServiceNotFound indicates no visible Service has the slug.
	ErrServiceNotFound
	// ErrServiceAlreadyExists indicates the slug is unavailable.
	ErrServiceAlreadyExists
	// ErrService indicates a Service change was refused or its outcome is
	// unknown. Use errors.As with *ServiceError for the reason.
	ErrService
	// ErrCloudOnly indicates a Service call on the local backend; Services need a cloud backend.
	ErrCloudOnly

	// ErrSnapshotImport retains whether a failed archive import committed its batch.
	ErrSnapshotImport
	// ErrSnapshotVerification retains the whole-group verification report.
	ErrSnapshotVerification
	// ErrSnapshotRemovalRecovery means removal committed but cleanup needs recovery.
	ErrSnapshotRemovalRecovery
	// ErrSnapshotGroupRemovalRecovery means whole-history removal committed but needs cleanup.
	ErrSnapshotGroupRemovalRecovery
	// ErrResizeTimeout indicates a live resize did not converge before its deadline.
	ErrResizeTimeout
	// ErrResizeWait indicates observation failed without proving a final resize outcome.
	ErrResizeWait
)

func (k ErrorKind) String() string {
	switch k {
	case ErrSandboxNotFound:
		return "SandboxNotFound"
	case ErrSandboxNotRunning:
		return "SandboxNotRunning"
	case ErrSandboxAlreadyExists:
		return "SandboxAlreadyExists"
	case ErrSandboxReplaced:
		return "SandboxReplaced"
	case ErrSandboxStopTimedOut:
		return "SandboxStopTimedOut"
	case ErrSandboxStillRunning:
		return "SandboxStillRunning"
	case ErrVolumeNotFound:
		return "VolumeNotFound"
	case ErrVolumeAlreadyExists:
		return "VolumeAlreadyExists"
	case ErrExecTimeout:
		return "ExecTimeout"
	case ErrStopTimeout:
		return "StopTimeout"
	case ErrResizeWait:
		return "ResizeWait"
	case ErrResizeTimeout:
		return "ResizeTimeout"
	case ErrExecFailed:
		return "ExecFailed"
	case ErrFilesystem:
		return "Filesystem"
	case ErrPathNotFound:
		return "PathNotFound"
	case ErrImageNotFound:
		return "ImageNotFound"
	case ErrImageInUse:
		return "ImageInUse"
	case ErrImagePullFailed:
		return "ImagePullFailed"
	case ErrSnapshotNotFound:
		return "SnapshotNotFound"
	case ErrSnapshotAlreadyExists:
		return "SnapshotAlreadyExists"
	case ErrSnapshotSandboxRunning:
		return "SnapshotSandboxRunning"
	case ErrSnapshotImageMissing:
		return "SnapshotImageMissing"
	case ErrSnapshotIntegrity:
		return "SnapshotIntegrity"
	case ErrSnapshotMigration:
		return "SnapshotMigration"
	case ErrSnapshotImport:
		return "SnapshotImport"
	case ErrSnapshotGroupRemovalRecovery:
		return "SnapshotGroupRemovalRecovery"
	case ErrSnapshotRemovalRecovery:
		return "SnapshotRemovalRecovery"
	case ErrSnapshotVerification:
		return "SnapshotVerification"
	case ErrSnapshotSourceRecovery:
		return "SnapshotSourceRecovery"
	case ErrPatchFailed:
		return "PatchFailed"
	case ErrNetworkPolicy:
		return "NetworkPolicy"
	case ErrSecretViolation:
		return "SecretViolation"
	case ErrTLS:
		return "TLS"
	case ErrIO:
		return "IO"
	case ErrInvalidConfig:
		return "InvalidConfig"
	case ErrInvalidArgument:
		return "InvalidArgument"
	case ErrInvalidHandle:
		return "InvalidHandle"
	case ErrBufferTooSmall:
		return "BufferTooSmall"
	case ErrCancelled:
		return "Cancelled"
	case ErrRuntimeNotInstalled:
		return "RuntimeNotInstalled"
	case ErrRuntimeIncomplete:
		return "RuntimeIncomplete"
	case ErrLibraryNotLoaded:
		return "LibraryNotLoaded"
	case ErrMetricsDisabled:
		return "MetricsDisabled"
	case ErrMetricsUnavailable:
		return "MetricsUnavailable"
	case ErrUnsupportedOperation:
		return "UnsupportedOperation"
	case ErrCloudOnly:
		return "CloudOnly"
	case ErrModificationNotConfirmed:
		return "ModificationNotConfirmed"
	case ErrInternal:
		return "Internal"
	case ErrNoDefaultCommand:
		return "NoDefaultCommand"
	case ErrServiceNotFound:
		return "ServiceNotFound"
	case ErrServiceAlreadyExists:
		return "ServiceAlreadyExists"
	case ErrService:
		return "Service"
	default:
		return "Unknown"
	}
}

// Error is the standard error type returned by microsandbox operations.
// Use errors.As to extract detailed information.
type Error struct {
	Kind    ErrorKind
	Message string
	Cause   error
	// Changed says whether a failed Service create, update, enable, disable or remove may have
	// been applied. It is empty for errors from other operations.
	Changed ChangeState
}

// PublishedSnapshot names an artifact published despite source recovery failure.
type PublishedSnapshot struct {
	Kind       string
	Path       string
	SnapshotID string
	Digest     string
	// HeadUpdate describes this publication; nil means no group outcome was reported.
	HeadUpdate *SnapshotHeadUpdate
}

// SnapshotImportOutcome describes publication certainty, not whether the call succeeded.
type SnapshotImportOutcome string

const (
	SnapshotImportNotCommitted SnapshotImportOutcome = "not_committed"
	SnapshotImportCommitted    SnapshotImportOutcome = "committed"
	SnapshotImportUnknown      SnapshotImportOutcome = "unknown"
)

// SnapshotImportDetails identifies the attempt and preserves its original diagnostic.
type SnapshotImportDetails struct {
	OperationID string
	Archives    []string
	GroupPath   *string
	Outcome     SnapshotImportOutcome
	Detail      string
}

// SnapshotImportError may report committed work. Inspect Details before retrying.
type SnapshotImportError struct {
	Details SnapshotImportDetails
	err     *Error
}

func (e *SnapshotImportError) Error() string { return e.err.Message }
func (e *SnapshotImportError) Unwrap() error { return e.err }

// SnapshotRemovalRecoveryError preserves a committed removal when catalog cleanup fails.
type SnapshotRemovalRecoveryError struct {
	Result *CheckpointRemoveResult
	Detail string
	err    *Error
}

func (e *SnapshotRemovalRecoveryError) Error() string { return e.err.Message }
func (e *SnapshotRemovalRecoveryError) Unwrap() error { return e.err }

// SnapshotGroupRemovalRecoveryError preserves a committed removal when catalog cleanup fails.
type SnapshotGroupRemovalRecoveryError struct {
	Result *SnapshotRemoveResult
	Detail string
	err    *Error
}

func (e *SnapshotGroupRemovalRecoveryError) Error() string { return e.err.Message }
func (e *SnapshotGroupRemovalRecoveryError) Unwrap() error { return e.err }

// SnapshotVerificationError preserves per-member results without treating corruption as success.
type SnapshotVerificationError struct {
	Report *SnapshotGroupVerifyReport
	err    *Error
}

func (e *SnapshotVerificationError) Error() string { return e.err.Message }
func (e *SnapshotVerificationError) Unwrap() error { return e.err }

// SnapshotSourceRecoveryDetails contains recovery locators. Their presence does not
// imply the source is running, safely paused, or eligible for ordinary resume.
type SnapshotSourceRecoveryDetails struct {
	SourceSandbox    string
	CheckpointID     string
	CheckpointRoot   string
	CheckpointPath   string
	Artifact         *PublishedSnapshot
	Detail           string
	PublicationError *string
}

// SnapshotSourceRecoveryError reports partial capture success without losing recovery metadata.
// Use errors.As to obtain this type; IsKind also recognizes ErrSnapshotSourceRecovery.
type SnapshotSourceRecoveryError struct {
	Recovery SnapshotSourceRecoveryDetails
	err      *Error
}

func (e *SnapshotSourceRecoveryError) Error() string { return e.err.Error() }

// Unwrap preserves access to the standard SDK error kind.
func (e *SnapshotSourceRecoveryError) Unwrap() error { return e.err }

// ResizeTimeoutError reports a live resize wait that expired, with the last
// observed status. Status is empty when no read completed before the deadline.
// Use errors.As to obtain this type; IsKind also recognizes ErrResizeTimeout.
type ResizeTimeoutError struct {
	Status []ResourceResizeStatus
	err    *Error
}

func (e *ResizeTimeoutError) Error() string { return e.err.Error() }

// Unwrap preserves access to the standard SDK error kind.
func (e *ResizeTimeoutError) Unwrap() error { return e.err }

// ServiceErrorReason says why a Service change did not complete.
type ServiceErrorReason string

const (
	// ServiceReasonQuotaExceeded means the organization Service limit was reached.
	ServiceReasonQuotaExceeded ServiceErrorReason = "service_quota_exceeded"
	// ServiceReasonSandboxLimitExceeded means the target sandbox's Service limit was reached.
	ServiceReasonSandboxLimitExceeded ServiceErrorReason = "sandbox_service_limit_exceeded"
	// ServiceReasonConflict means the Service changed; get it before retrying.
	ServiceReasonConflict ServiceErrorReason = "service_conflict"
	// ServiceReasonDetached means the Service is detached; set a target.
	ServiceReasonDetached ServiceErrorReason = "service_detached"
	// ServiceReasonTargetUnreachable means the target cannot be reached; retry later.
	ServiceReasonTargetUnreachable ServiceErrorReason = "target_unreachable"
	// ServiceReasonTargetNotRunning means the target sandbox is not running; start it, then retry.
	ServiceReasonTargetNotRunning ServiceErrorReason = "sandbox_not_running"
	// ServiceReasonChangesPaused means Service changes are paused; retry later.
	ServiceReasonChangesPaused ServiceErrorReason = "service_changes_paused"
	// ServiceReasonOutcomeUnknown means the change may have been applied; get and check the Service.
	ServiceReasonOutcomeUnknown ServiceErrorReason = "outcome_unknown"
	// ServiceReasonOther is an unrecognized reason; the ServiceError raw fields preserve the refusal.
	ServiceReasonOther ServiceErrorReason = "other"
)

// ChangeState says whether a failed Service change may have been applied.
type ChangeState string

const (
	// ChangeUnchanged means nothing changed.
	ChangeUnchanged ChangeState = "unchanged"
	// ChangeUnknown means the change may have been applied; get and check the Service.
	ChangeUnknown ChangeState = "unknown"
)

// ServiceError reports a refused Service change or one whose outcome is unknown.
// Use errors.As to obtain this type; IsKind also recognizes ErrService.
type ServiceError struct {
	// Slug of the Service the change addressed.
	Slug string
	// Reason says why the change did not complete.
	Reason ServiceErrorReason
	// RetryAfter is the retry delay returned with the refusal, or zero when none was returned.
	RetryAfter time.Duration
	// Changed says whether the change may have been applied.
	Changed ChangeState
	// RawCode is the raw error code returned with a ServiceReasonOther refusal, or empty otherwise.
	RawCode string
	// RawStatus is the HTTP status returned with a ServiceReasonOther refusal, or zero otherwise.
	RawStatus int
	// RawMessage is the raw message returned with a ServiceReasonOther refusal, or empty otherwise.
	RawMessage string
	err        *Error
}

func (e *ServiceError) Error() string { return e.err.Error() }

// Unwrap preserves access to the standard SDK error kind.
func (e *ServiceError) Unwrap() error { return e.err }

// Error implements the error interface.
//
// The string form deliberately omits the Kind to avoid duplicating the
// category when the underlying message already describes it (e.g. a
// sandbox-not-found kind paired with the runtime message "sandbox not
// found: foo"). Callers that need to branch on the category should use
// IsKind or errors.As against *Error — Kind is still preserved on the
// struct.
func (e *Error) Error() string {
	switch {
	case e.Message == "" && e.Cause != nil:
		return e.Cause.Error()
	case e.Cause != nil:
		return fmt.Sprintf("%s: %v", e.Message, e.Cause)
	case e.Message == "":
		return e.Kind.String()
	default:
		return e.Message
	}
}

// Unwrap supports errors.Is / errors.As.
func (e *Error) Unwrap() error { return e.Cause }

// IsKind reports whether err (or any wrapped error) is a microsandbox.Error
// with the given kind.
func IsKind(err error, kind ErrorKind) bool {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind == kind
	}
	return false
}

// wrapFFI converts an error returned by the internal/ffi package into a
// typed *microsandbox.Error. context.Canceled and context.DeadlineExceeded
// map to ErrCancelled (preserving the original via Cause); other non-ffi
// errors surface as ErrInternal. Returns nil for a nil err.
func wrapFFI(err error) error {
	if err == nil {
		return nil
	}
	var fe *ffi.Error
	if errors.As(err, &fe) {
		if fe.Kind == ffi.KindSnapshotRemovalRecovery && len(fe.Removal) != 0 {
			var result CheckpointRemoveResult
			if json.Unmarshal(fe.Removal, &result) == nil {
				return &SnapshotRemovalRecoveryError{Result: &result, Detail: fe.Detail, err: &Error{Kind: ErrSnapshotRemovalRecovery, Message: fe.Message, Cause: fe}}
			}
		}
		if fe.Kind == ffi.KindSnapshotGroupRemovalRecovery && len(fe.Removal) != 0 {
			var result SnapshotRemoveResult
			if json.Unmarshal(fe.Removal, &result) == nil {
				return &SnapshotGroupRemovalRecoveryError{Result: &result, Detail: fe.Detail, err: &Error{Kind: ErrSnapshotGroupRemovalRecovery, Message: fe.Message, Cause: fe}}
			}
		}
		if fe.Kind == ffi.KindSnapshotVerification && len(fe.Report) != 0 {
			var report SnapshotGroupVerifyReport
			if json.Unmarshal(fe.Report, &report) == nil {
				return &SnapshotVerificationError{Report: &report, err: &Error{Kind: ErrSnapshotVerification, Message: fe.Message, Cause: fe}}
			}
		}
		if fe.Kind == ffi.KindSnapshotImport && fe.Import != nil {
			d := fe.Import
			return &SnapshotImportError{
				Details: SnapshotImportDetails{
					OperationID: d.OperationID, Archives: append([]string(nil), d.Archives...),
					GroupPath: cloneStringPtr(d.GroupPath), Outcome: SnapshotImportOutcome(d.Outcome), Detail: d.Detail,
				},
				err: &Error{Kind: ErrSnapshotImport, Message: fe.Message, Cause: fe},
			}
		}
		baseError := func(kind ErrorKind) *Error {
			base := &Error{Kind: kind, Message: fe.Message}
			if fe.Changed != "" {
				base.Changed = changeStateFromFFI(fe.Changed)
			}
			return base
		}
		if fe.Kind == ffi.KindSnapshotSourceRecovery && fe.Recovery != nil {
			r := fe.Recovery
			recovery := SnapshotSourceRecoveryDetails{
				SourceSandbox: r.SourceSandbox, CheckpointID: r.CheckpointID,
				CheckpointRoot: r.CheckpointRoot, CheckpointPath: r.CheckpointPath,
				Detail: r.Detail, PublicationError: cloneStringPtr(r.PublicationError),
			}
			if a := r.Artifact; a != nil {
				recovery.Artifact = &PublishedSnapshot{
					Kind: a.Kind, Path: a.Path, SnapshotID: a.SnapshotID, Digest: a.Digest,
					HeadUpdate: snapshotHeadUpdateFromInfo(a.HeadUpdate),
				}
			}
			return &SnapshotSourceRecoveryError{
				Recovery: recovery, err: baseError(ErrSnapshotSourceRecovery),
			}
		}
		if fe.Kind == ffi.KindResizeWait {
			var details ResizeWaitError
			if json.Unmarshal(fe.ResizeWait, &details) == nil && details.Reason != "" {
				details.err = baseError(ErrResizeWait)
				return &details
			}
		}
		if fe.Kind == ffi.KindResizeTimeout {
			status := []ResourceResizeStatus{}
			if len(fe.ResizeStatus) > 0 {
				if parsed, err := parseResizeStatus(string(fe.ResizeStatus)); err == nil && parsed != nil {
					status = parsed
				}
			}
			return &ResizeTimeoutError{
				Status: status, err: baseError(ErrResizeTimeout),
			}
		}
		if fe.Kind == ffi.KindService && fe.Service != nil {
			details := fe.Service
			retryAfter := retryAfterFromMillis(details.RetryAfterMs)
			base := baseError(ErrService)
			if base.Changed == "" {
				base.Changed = ChangeUnknown
			}
			return &ServiceError{
				Slug: details.Slug, Reason: serviceReasonFromFFI(details.Reason),
				RetryAfter: retryAfter, Changed: base.Changed,
				RawCode: details.RawCode, RawStatus: details.RawStatus, RawMessage: details.RawMessage,
				err: base,
			}
		}
		return baseError(kindFromFFI(fe.Kind))
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return &Error{Kind: ErrCancelled, Message: err.Error(), Cause: err}
	}
	return &Error{Kind: ErrInternal, Message: err.Error(), Cause: err}
}

func retryAfterFromMillis(ms *uint64) time.Duration {
	if ms == nil {
		return 0
	}
	const maxDurationMillis = uint64(math.MaxInt64) / uint64(time.Millisecond)
	if *ms > maxDurationMillis {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(*ms) * time.Millisecond
}

// wrapServiceChange ensures every failed Service change reports whether it may have been applied.
func wrapServiceChange(err error) error {
	var undispatched *ffi.UndispatchedServiceChangeError
	requestNotSent := errors.As(err, &undispatched)
	err = wrapFFI(err)
	if err == nil {
		return nil
	}

	var base *Error
	if !errors.As(err, &base) || base.Changed != "" {
		return err
	}

	if requestNotSent {
		base.Changed = ChangeUnchanged
	} else {
		base.Changed = ChangeUnknown
	}
	var serviceErr *ServiceError
	if errors.As(err, &serviceErr) {
		serviceErr.Changed = base.Changed
	}
	return err
}

// serviceReasonFromFFI maps a reason this SDK version does not list to ServiceReasonOther.
func serviceReasonFromFFI(reason string) ServiceErrorReason {
	switch known := ServiceErrorReason(reason); known {
	case ServiceReasonQuotaExceeded, ServiceReasonSandboxLimitExceeded,
		ServiceReasonConflict, ServiceReasonDetached, ServiceReasonTargetUnreachable,
		ServiceReasonTargetNotRunning, ServiceReasonChangesPaused, ServiceReasonOutcomeUnknown:
		return known
	default:
		return ServiceReasonOther
	}
}

// changeStateFromFFI fails closed: anything but "unchanged" means the change may have applied.
func changeStateFromFFI(changed string) ChangeState {
	if ChangeState(changed) == ChangeUnchanged {
		return ChangeUnchanged
	}
	return ChangeUnknown
}

func kindFromFFI(kind string) ErrorKind {
	switch kind {
	case ffi.KindSandboxNotFound:
		return ErrSandboxNotFound
	case ffi.KindSandboxNotRunning:
		return ErrSandboxNotRunning
	case ffi.KindSandboxAlreadyExists:
		return ErrSandboxAlreadyExists
	case ffi.KindSandboxReplaced:
		return ErrSandboxReplaced
	case ffi.KindSandboxStopTimedOut:
		return ErrSandboxStopTimedOut
	case ffi.KindSandboxStillRunning:
		return ErrSandboxStillRunning
	case ffi.KindVolumeNotFound:
		return ErrVolumeNotFound
	case ffi.KindVolumeAlreadyExists:
		return ErrVolumeAlreadyExists
	case ffi.KindExecTimeout:
		return ErrExecTimeout
	case ffi.KindStopTimeout:
		return ErrStopTimeout
	case ffi.KindResizeWait:
		return ErrResizeWait
	case ffi.KindResizeTimeout:
		return ErrResizeTimeout
	case ffi.KindNoDefaultCommand:
		return ErrNoDefaultCommand
	case ffi.KindFilesystem:
		return ErrFilesystem
	case ffi.KindImageNotFound:
		return ErrImageNotFound
	case ffi.KindImageInUse:
		return ErrImageInUse
	case ffi.KindSnapshotNotFound:
		return ErrSnapshotNotFound
	case ffi.KindSnapshotAlreadyExists:
		return ErrSnapshotAlreadyExists
	case ffi.KindSnapshotSandboxRunning:
		return ErrSnapshotSandboxRunning
	case ffi.KindSnapshotImageMissing:
		return ErrSnapshotImageMissing
	case ffi.KindSnapshotIntegrity:
		return ErrSnapshotIntegrity
	case ffi.KindSnapshotMigration:
		return ErrSnapshotMigration
	case ffi.KindSnapshotImport:
		return ErrSnapshotImport
	case ffi.KindSnapshotGroupRemovalRecovery:
		return ErrSnapshotGroupRemovalRecovery
	case ffi.KindSnapshotRemovalRecovery:
		return ErrSnapshotRemovalRecovery
	case ffi.KindSnapshotVerification:
		return ErrSnapshotVerification
	case ffi.KindSnapshotSourceRecovery:
		return ErrSnapshotSourceRecovery
	case ffi.KindPatchFailed:
		return ErrPatchFailed
	case ffi.KindIO:
		return ErrIO
	case ffi.KindInvalidConfig:
		return ErrInvalidConfig
	case ffi.KindInvalidArgument:
		return ErrInvalidArgument
	case ffi.KindInvalidHandle:
		return ErrInvalidHandle
	case ffi.KindBufferTooSmall:
		return ErrBufferTooSmall
	case ffi.KindCancelled:
		return ErrCancelled
	case "runtime_not_installed":
		return ErrRuntimeNotInstalled
	case "runtime_incomplete":
		return ErrRuntimeIncomplete
	case ffi.KindLibraryNotLoaded:
		return ErrLibraryNotLoaded
	case ffi.KindMetricsDisabled:
		return ErrMetricsDisabled
	case ffi.KindMetricsUnavailable:
		return ErrMetricsUnavailable
	case ffi.KindUnsupportedOperation:
		return ErrUnsupportedOperation
	case ffi.KindCloudOnly:
		return ErrCloudOnly
	case ffi.KindModificationNotConfirmed:
		return ErrModificationNotConfirmed
	case ffi.KindServiceNotFound:
		return ErrServiceNotFound
	case ffi.KindServiceAlreadyExists:
		return ErrServiceAlreadyExists
	case ffi.KindService:
		return ErrService
	default:
		return ErrInternal
	}
}
