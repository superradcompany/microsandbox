package microsandbox

import "context"

// ReadStreamAt opens a chunked read starting at offset. A nil length reads
// from offset to EOF; any supplied length, including zero, bounds the stream.
//
// The returned stream is the same FsReadStream as SandboxFSOps.ReadStream and
// must be closed with its Close method. Use it instead of ReadAt for large
// ranges: data is delivered in chunks, and the stream keeps the open handle
// (and the run it retains) from being released until the stream closes.
//
// Finish the stream before Close on the handle: Close releases the guest
// handle and may interrupt the stream.
//
// After Close, ReadStreamAt returns ErrInvalidHandle. A nil or zero-value
// handle is invalid in the same way.
func (h *FsHandle) ReadStreamAt(ctx context.Context, offset uint64, length *uint64) (*FsReadStream, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	inner, err := h.inner.ReadStreamAt(ctx, offset, length)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsReadStream{inner: inner}, nil
}

// WriteStreamAt opens a chunked write starting at offset. A nil length is
// unbounded; any supplied length, including zero, bounds the stream. Chunks
// that exceed the remaining bound are rejected before they reach the guest.
//
// An append-opened handle cannot honor offset because the guest always writes
// at end of file, so WriteStreamAt returns ErrUnsupportedOperation. Reopen the
// file without Append for positional writes.
//
// The returned stream is the same FsWriteStream as SandboxFSOps.WriteStream.
// It must be closed with Close(ctx), which finalizes the write.
//
// Finish the stream before Close on the handle: Close releases the guest
// handle and may interrupt the stream, so an unfinished write stream may not
// finalize.
//
// After Close on the handle, WriteStreamAt returns ErrInvalidHandle. A nil or
// zero-value handle is invalid in the same way.
func (h *FsHandle) WriteStreamAt(ctx context.Context, offset uint64, length *uint64) (*FsWriteStream, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	if h.append {
		return nil, &Error{
			Kind:    ErrUnsupportedOperation,
			Message: "WriteStreamAt is not supported on a handle opened with Append; reopen without Append for positional writes",
		}
	}
	// Copy the caller's bound so a later mutation cannot change it underneath
	// the stream accounting.
	var remaining *uint64
	if length != nil {
		value := *length
		remaining = &value
	}
	inner, err := h.inner.WriteStreamAt(ctx, offset, length)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &FsWriteStream{inner: inner, remaining: remaining}, nil
}
