package microsandbox

import (
	"context"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// FsSetAttrs selects metadata fields to change. Nil fields are left unchanged,
// and the zero value is a no-op.
//
// Times are carried to the guest as whole Unix seconds, so sub-second
// precision is truncated.
type FsSetAttrs struct {
	Mode       *uint32
	UID        *uint32
	GID        *uint32
	Size       *uint64
	AccessTime *time.Time
	ModTime    *time.Time
}

// isZero reports whether attrs requests no metadata change.
func (a FsSetAttrs) isZero() bool {
	return a.Mode == nil &&
		a.UID == nil &&
		a.GID == nil &&
		a.Size == nil &&
		a.AccessTime == nil &&
		a.ModTime == nil
}

// unixSeconds converts an optional timestamp to whole Unix seconds.
func unixSeconds(t *time.Time) *int64 {
	if t == nil {
		return nil
	}
	seconds := t.Unix()
	return &seconds
}

// buildFFIFsSetAttrs translates FsSetAttrs into the FFI wire shape.
func buildFFIFsSetAttrs(a FsSetAttrs) ffi.FsSetAttrs {
	return ffi.FsSetAttrs{
		Mode:  a.Mode,
		UID:   a.UID,
		GID:   a.GID,
		Size:  a.Size,
		Atime: unixSeconds(a.AccessTime),
		Mtime: unixSeconds(a.ModTime),
	}
}

// SetStat updates metadata for a path. Nil fields in attrs are left unchanged;
// the zero FsSetAttrs returns nil without contacting the guest. Times are whole
// Unix seconds, so sub-second precision is truncated.
//
// followSymlink selects the final symlink itself when false and its target when
// true. A symlink has no length of its own, so Size is rejected when
// followSymlink is false. Resizing with followSymlink false requires a guest
// with the no-follow resize capability; older guests return
// ErrUnsupportedOperation before mutating. Path support depends on the backend,
// and the guest is authoritative for values it cannot apply; its error is
// surfaced unchanged.
func (fs *SandboxFSOps) SetStat(ctx context.Context, path string, followSymlink bool, attrs FsSetAttrs) error {
	if attrs.isZero() {
		return nil
	}
	return wrapFFI(fs.sandbox.inner.FsSetStat(ctx, path, followSymlink, buildFFIFsSetAttrs(attrs)))
}

// SetStat updates metadata for the open handle. Nil fields are left unchanged;
// the zero FsSetAttrs returns nil without contacting the guest. Times are whole
// Unix seconds, so sub-second precision is truncated.
//
// Handle mutation is local-only because handles are local-only. After Close,
// SetStat returns ErrInvalidHandle.
func (h *FsHandle) SetStat(ctx context.Context, attrs FsSetAttrs) error {
	// Check the closed state first so a closed handle still reports
	// ErrInvalidHandle for a no-op attrs value.
	if err := h.requireOpen(); err != nil {
		return err
	}
	if attrs.isZero() {
		return nil
	}
	return wrapFFI(h.inner.SetStat(ctx, buildFFIFsSetAttrs(attrs)))
}
