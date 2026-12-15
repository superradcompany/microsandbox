package microsandbox

import "context"

// ReadAt reads up to length bytes starting at offset. Every read is
// positional and does not move a shared file position.
//
// A nil length reads from offset to EOF. Any supplied length, including zero,
// bounds the read. The result may be shorter than the request at EOF and is
// empty when offset is at or past the end. Reading a very large range to EOF
// loads it into caller-controlled memory; use ReadStreamAt for large ranges so
// the stream keeps reading this open handle instead of reopening the path.
//
// After Close, ReadAt returns ErrInvalidHandle. A nil or zero-value handle is
// invalid in the same way.
func (h *FsHandle) ReadAt(ctx context.Context, offset uint64, length *uint64) ([]byte, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	data, err := h.inner.ReadAt(ctx, offset, length)
	if err != nil {
		return nil, wrapFFI(err)
	}
	return data, nil
}

// WriteAt writes data at offset. Every write is positional and does not move
// a shared file position; a later read uses its own explicit offset.
//
// An append-opened handle cannot honor offset because the guest always writes
// at end of file, so WriteAt returns ErrUnsupportedOperation. Reopen the file
// without Append for positional writes.
//
// After Close, WriteAt returns ErrInvalidHandle. A nil or zero-value handle is
// invalid in the same way.
func (h *FsHandle) WriteAt(ctx context.Context, offset uint64, data []byte) error {
	if err := h.requireOpen(); err != nil {
		return err
	}
	if h.append {
		return &Error{
			Kind:    ErrUnsupportedOperation,
			Message: "WriteAt is not supported on a handle opened with Append; reopen without Append for positional writes",
		}
	}
	return wrapFFI(h.inner.WriteAt(ctx, offset, data))
}
