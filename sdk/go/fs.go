package microsandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// SandboxFSOps provides filesystem operations on a running sandbox. Obtain
// via Sandbox.FS.
type SandboxFSOps struct {
	sandbox *Sandbox
}

// FsEntry is a single directory listing entry.
type FsEntry struct {
	Path       string
	Kind       FsEntryKind
	Size       int64
	Mode       uint32
	UID        uint32
	GID        uint32
	AccessTime time.Time // zero-valued if the guest did not report a timestamp
	ModTime    time.Time // zero-valued if the guest did not report a timestamp
}

// FsStat is file metadata.
type FsStat struct {
	Path       string
	Kind       FsEntryKind
	Size       int64
	Mode       uint32
	UID        uint32
	GID        uint32
	Readonly   bool
	AccessTime time.Time // zero-valued if the guest did not report a timestamp
	ModTime    time.Time // zero-valued if the guest did not report a timestamp
	CreateTime time.Time // zero-valued if the guest did not report a timestamp
	IsDir      bool
}

// fsEntryFromFFI maps one raw listing entry into the public FsEntry type.
func fsEntryFromFFI(raw ffi.FsEntry) FsEntry {
	return FsEntry{
		Path:       raw.Path,
		Kind:       FsEntryKind(raw.Kind),
		Size:       raw.Size,
		Mode:       raw.Mode,
		UID:        raw.UID,
		GID:        raw.GID,
		AccessTime: raw.AccessTime(),
		ModTime:    raw.ModTime(),
	}
}

// fsStatFromFFI maps raw stat metadata into the public FsStat type for path.
func fsStatFromFFI(path string, raw *ffi.FsStat) *FsStat {
	return &FsStat{
		Path:       path,
		Kind:       FsEntryKind(raw.Kind),
		Size:       raw.Size,
		Mode:       raw.Mode,
		UID:        raw.UID,
		GID:        raw.GID,
		Readonly:   raw.Readonly,
		AccessTime: raw.AccessTime(),
		ModTime:    raw.ModTime(),
		CreateTime: raw.CreatedTime(),
		IsDir:      raw.Kind == string(FsEntryKindDirectory),
	}
}

// Read reads the contents of a file from the sandbox.
//
// The default FFI buffer is 1 MiB. For files larger than ~750 KiB (after
// base64 inflation) the runtime returns BufferTooSmall on the single-shot
// path; this method transparently falls back to ReadStream so callers get a
// uniform Read-returns-bytes interface up to runtime memory limits.
func (fs *SandboxFSOps) Read(ctx context.Context, path string) ([]byte, error) {
	data, err := fs.sandbox.inner.FsRead(ctx, path)
	if err == nil {
		return data, nil
	}
	wrapped := wrapFFI(err)
	if !IsKind(wrapped, ErrBufferTooSmall) {
		return nil, wrapped
	}
	stream, sErr := fs.ReadStream(ctx, path)
	if sErr != nil {
		return nil, wrapped
	}
	defer stream.Close()
	var buf []byte
	for {
		chunk, rErr := stream.Recv(ctx)
		if rErr != nil {
			return nil, rErr
		}
		if chunk == nil {
			return buf, nil
		}
		buf = append(buf, chunk...)
	}
}

// ReadString reads a file and returns its contents as a string.
func (fs *SandboxFSOps) ReadString(ctx context.Context, path string) (string, error) {
	data, err := fs.Read(ctx, path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Write writes data to a file in the sandbox, creating or truncating it.
func (fs *SandboxFSOps) Write(ctx context.Context, path string, data []byte) error {
	return wrapFFI(fs.sandbox.inner.FsWrite(ctx, path, data))
}

// WriteString writes a string to a file in the sandbox.
func (fs *SandboxFSOps) WriteString(ctx context.Context, path, content string) error {
	return fs.Write(ctx, path, []byte(content))
}

// List lists the entries in a directory in the sandbox.
func (fs *SandboxFSOps) List(ctx context.Context, path string) ([]FsEntry, error) {
	raw, err := fs.sandbox.inner.FsList(ctx, path)
	if err != nil {
		return nil, wrapFFI(err)
	}
	entries := make([]FsEntry, len(raw))
	for i, e := range raw {
		entries[i] = fsEntryFromFFI(e)
	}
	return entries, nil
}

// Stat returns metadata for a file or directory.
func (fs *SandboxFSOps) Stat(ctx context.Context, path string) (*FsStat, error) {
	raw, err := fs.sandbox.inner.FsStat(ctx, path)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return fsStatFromFFI(path, raw), nil
}

// CopyFromHost copies a host file into the sandbox.
func (fs *SandboxFSOps) CopyFromHost(ctx context.Context, hostPath, guestPath string) error {
	return wrapFFI(fs.sandbox.inner.FsCopyFromHost(ctx, hostPath, guestPath))
}

// CopyToHost copies a sandbox file to the host.
func (fs *SandboxFSOps) CopyToHost(ctx context.Context, guestPath, hostPath string) error {
	return wrapFFI(fs.sandbox.inner.FsCopyToHost(ctx, guestPath, hostPath))
}

// Mkdir creates a directory (and any missing parents) inside the sandbox.
func (fs *SandboxFSOps) Mkdir(ctx context.Context, path string) error {
	return wrapFFI(fs.sandbox.inner.FsMkdir(ctx, path))
}

// Remove deletes a single file. Use RemoveDir for directories.
func (fs *SandboxFSOps) Remove(ctx context.Context, path string) error {
	return wrapFFI(fs.sandbox.inner.FsRemove(ctx, path))
}

// RemoveDir removes a directory recursively.
func (fs *SandboxFSOps) RemoveDir(ctx context.Context, path string) error {
	return wrapFFI(fs.sandbox.inner.FsRemoveDir(ctx, path))
}

// Copy copies a file within the sandbox.
func (fs *SandboxFSOps) Copy(ctx context.Context, src, dst string) error {
	return wrapFFI(fs.sandbox.inner.FsCopy(ctx, src, dst))
}

// Rename renames (or moves) a file or directory within the sandbox.
func (fs *SandboxFSOps) Rename(ctx context.Context, src, dst string) error {
	return wrapFFI(fs.sandbox.inner.FsRename(ctx, src, dst))
}

// Exists reports whether a file or directory exists at the given path.
func (fs *SandboxFSOps) Exists(ctx context.Context, path string) (bool, error) {
	ok, err := fs.sandbox.inner.FsExists(ctx, path)
	if err != nil {
		return false, wrapFFI(err)
	}
	return ok, nil
}

// ---------------------------------------------------------------------------
// Streaming read
// ---------------------------------------------------------------------------

// FsReadStream is an open streaming read from a guest file. Obtain via
// SandboxFSOps.ReadStream or FsHandle.ReadStreamAt. Must be closed with Close
// when done.
type FsReadStream struct {
	inner           *ffi.FsReadStreamHandle
	cursorUncertain atomic.Bool
}

// Recv returns the next chunk of data. Returns nil, nil at EOF.
//
// A cancelled receive may have already dequeued a chunk in the FFI layer before
// the caller stopped waiting, so subsequent Recv calls return ErrFilesystem;
// close and reopen the stream to resume without silent byte gaps.
func (s *FsReadStream) Recv(ctx context.Context) ([]byte, error) {
	if s.cursorUncertain.Load() {
		return nil, &Error{
			Kind:    ErrFilesystem,
			Message: "read stream position is unreliable after a cancelled receive; close and reopen the stream",
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, wrapFFI(err)
	}
	chunk, err := s.inner.Recv(ctx)
	if err != nil {
		wrapped := wrapFFI(err)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			IsKind(wrapped, ErrCancelled) {
			s.cursorUncertain.Store(true)
		}
		return nil, wrapped
	}
	return chunk, nil
}

// WriteTo implements io.WriterTo: drains the stream into w using
// context.Background and returns the total bytes written. The caller still
// owns the stream — Close it when done. For ctx-controlled draining, use
// CopyTo.
//
// On a write error, WriteTo returns the partial byte count and the error;
// the underlying read stream is left open so the caller can decide how to
// recover or release it.
func (s *FsReadStream) WriteTo(w io.Writer) (int64, error) {
	return s.CopyTo(context.Background(), w)
}

// CopyTo drains the stream into w, honouring ctx for per-chunk cancellation.
// The caller still owns the stream — Close it when done.
func (s *FsReadStream) CopyTo(ctx context.Context, w io.Writer) (int64, error) {
	var total int64
	for {
		chunk, err := s.Recv(ctx)
		if err != nil {
			return total, err
		}
		if chunk == nil {
			return total, nil
		}
		n, err := w.Write(chunk)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
}

// Close releases the read stream handle.
func (s *FsReadStream) Close() error {
	return wrapFFI(s.inner.Close())
}

// ReadStream opens a streaming read from a guest file. The caller must close
// the returned FsReadStream when done.
func (fs *SandboxFSOps) ReadStream(ctx context.Context, path string) (*FsReadStream, error) {
	h, err := fs.sandbox.inner.FsReadStream(ctx, path)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsReadStream{inner: h}, nil
}

// ---------------------------------------------------------------------------
// Streaming write
// ---------------------------------------------------------------------------

// FsWriteStream is an open streaming write to a guest file. Obtain via
// SandboxFSOps.WriteStream or FsHandle.WriteStreamAt. Must be closed with
// Close to finalise the write.
type FsWriteStream struct {
	inner *ffi.FsWriteStreamHandle
	// remaining is the exact byte bound requested by a positional stream, or
	// nil when the stream is unbounded. Checking it before dispatch keeps an
	// oversized chunk from reaching the guest on the legacy stream path.
	remaining *uint64
	// writeUncertain records that a failed write may already have delivered
	// part of its chunk, so the remaining bound no longer matches the file.
	// Further writes are refused until the stream is closed and reopened.
	writeUncertain bool
}

// Write sends a chunk of data to the guest file. Implements io.Writer.
func (s *FsWriteStream) Write(p []byte) (int, error) {
	if err := s.writeChunk(context.Background(), p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteCtx sends a chunk of data with explicit context control.
func (s *FsWriteStream) WriteCtx(ctx context.Context, data []byte) error {
	return s.writeChunk(ctx, data)
}

// writeChunk bounds and dispatches one chunk. It rejects a cancelled context
// before dispatch so an already-cancelled caller cannot move the bound, and it
// stops a bounded stream after a failed dispatch because the guest may already
// hold part of that chunk.
func (s *FsWriteStream) writeChunk(ctx context.Context, data []byte) error {
	if s.writeUncertain {
		return &Error{
			Kind:    ErrFilesystem,
			Message: "write stream state is uncertain after a failed write; close the stream and reopen before writing again",
		}
	}
	if err := s.checkBound(len(data)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		// Nothing was dispatched, so the bound is still exact.
		return wrapFFI(err)
	}
	if err := wrapFFI(s.inner.Write(ctx, data)); err != nil {
		s.markWriteUncertain()
		return err
	}
	s.consumeBound(len(data))
	return nil
}

// markWriteUncertain stops later writes on a bounded stream whose bound can no
// longer be trusted. An unbounded stream has no range to exceed, so it may
// continue after a write error.
func (s *FsWriteStream) markWriteUncertain() {
	if s.remaining != nil {
		s.writeUncertain = true
	}
}

// checkBound reports whether a chunk would exceed the stream's declared length.
func (s *FsWriteStream) checkBound(size int) error {
	if s.remaining == nil {
		return nil
	}
	if uint64(size) > *s.remaining {
		return &Error{
			Kind: ErrInvalidArgument,
			Message: fmt.Sprintf(
				"write of %d bytes exceeds the remaining stream bound of %d",
				size,
				*s.remaining,
			),
		}
	}
	return nil
}

// consumeBound records a successfully dispatched chunk.
func (s *FsWriteStream) consumeBound(size int) {
	if s.remaining != nil {
		*s.remaining -= uint64(size)
	}
}

// Close finalises the write (sends EOF marker) and waits for the guest to
// confirm. Must be called to complete the write operation.
func (s *FsWriteStream) Close(ctx context.Context) error {
	return wrapFFI(s.inner.Close(ctx))
}

// WriteStream opens a streaming write to a guest file. The caller must call
// Close on the returned FsWriteStream to finalise the operation.
func (fs *SandboxFSOps) WriteStream(ctx context.Context, path string) (*FsWriteStream, error) {
	h, err := fs.sandbox.inner.FsWriteStream(ctx, path)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsWriteStream{inner: h}, nil
}
