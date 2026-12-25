package microsandbox

import (
	"context"
	"sync/atomic"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// FsOpenOptions selects file-open behavior. The zero value does not open a
// file: set Read, Write, or Append. The guest is authoritative for flag
// combinations, so every flag is passed through and an invalid combination
// surfaces the guest error.
type FsOpenOptions struct {
	Read  bool
	Write bool
	// Append positions writes at the end of the file. Positional writes on the
	// resulting handle return ErrUnsupportedOperation.
	Append    bool
	Create    bool
	Truncate  bool
	CreateNew bool

	// Mode holds the permission bits applied when the file is created. It is
	// ignored for an existing file. Nil uses the guest default.
	Mode *uint32

	// User is the guest user (user[:group]) to open as. Nil uses root.
	User *string
}

// FsHandle is an owned handle to an open guest file or directory. Obtain
// via SandboxFSOps.OpenFile or OpenDir.
//
// A handle retains the run that opened it, so it stays usable after the
// Sandbox Go object is closed. Close it explicitly when done: there is no
// finalizer, a second Close is a no-op, and any operation after Close
// returns ErrInvalidHandle.
//
// Operations on one handle do not queue: an overlapping call returns an error
// that reports the handle as busy, so serialize calls per handle.
//
// The zero value behaves as an already-closed handle: Close is a no-op and
// every operation returns ErrInvalidHandle.
type FsHandle struct {
	inner *ffi.FsHandleHandle
	path  string
	// append records the open flag because the guest ignores positional
	// offsets for append-opened files.
	append bool
	// dirCursorUncertain records that a cancelled ReadDir may have advanced
	// the guest cursor past a batch the caller never received.
	dirCursorUncertain atomic.Bool

	closed atomic.Bool
}

// buildFFIFsOpenOptions translates FsOpenOptions into the FFI wire shape.
func buildFFIFsOpenOptions(o FsOpenOptions) ffi.FsOpenOptions {
	return ffi.FsOpenOptions{
		Read:      o.Read,
		Write:     o.Write,
		Append:    o.Append,
		Create:    o.Create,
		Truncate:  o.Truncate,
		CreateNew: o.CreateNew,
		Mode:      o.Mode,
		User:      o.User,
	}
}

// OpenFile opens a guest file and returns an owned handle. The sandbox must
// be a local, SDK-owned sandbox; other backends return ErrUnsupportedOperation.
func (fs *SandboxFSOps) OpenFile(ctx context.Context, path string, options FsOpenOptions) (*FsHandle, error) {
	inner, err := fs.sandbox.inner.FsOpenFile(ctx, path, buildFFIFsOpenOptions(options))
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsHandle{inner: inner, path: path, append: options.Append}, nil
}

// OpenDir opens a guest directory and returns an owned handle. The sandbox
// must be local and SDK-owned, and the guest must support descriptor-based
// directory metadata. Unsupported backends or guests return ErrUnsupportedOperation.
func (fs *SandboxFSOps) OpenDir(ctx context.Context, path string) (*FsHandle, error) {
	inner, err := fs.sandbox.inner.FsOpenDir(ctx, path)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsHandle{inner: inner, path: path}, nil
}

// Close releases the handle. A second Close is a no-op. The handle is
// marked closed even when the guest close fails, because the native side
// consumes it either way. Close is not cancellable and waits for the guest
// close, matching FsReadStream.Close. A nil or zero-value handle owns
// nothing, so closing it is a no-op too.
func (h *FsHandle) Close() error {
	if h == nil || h.inner == nil || h.closed.Swap(true) {
		return nil
	}
	return wrapFFI(h.inner.Close())
}

// requireOpen reports ErrInvalidHandle for a nil, zero-value, or closed
// handle. Every operation that needs the native handle calls this first.
func (h *FsHandle) requireOpen() error {
	if h == nil || h.inner == nil || h.closed.Load() {
		return &Error{Kind: ErrInvalidHandle, Message: "filesystem handle already closed"}
	}
	return nil
}

// Stat returns metadata for the open entry. FsStat.Path is the path used to
// open the handle. After Close, Stat returns ErrInvalidHandle. A nil or
// zero-value handle is invalid in the same way.
func (h *FsHandle) Stat(ctx context.Context) (*FsStat, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	raw, err := h.inner.Stat(ctx)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return fsStatFromFFI(h.path, raw), nil
}
