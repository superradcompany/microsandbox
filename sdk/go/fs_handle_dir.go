package microsandbox

import "context"

// ReadDir returns the next batch of entries from an open directory handle.
//
// Each call advances the handle's directory cursor, so call it repeatedly
// until it returns an empty slice; concatenating the batches yields every
// entry exactly once. A nil limit uses the guest default batch size. A
// non-nil limit, including zero, is passed through unchanged; the guest
// decides how a zero limit is handled.
//
// Only a directory handle returns entries; a file handle surfaces the guest
// error. After Close, ReadDir returns ErrInvalidHandle. A nil or zero-value
// handle is invalid in the same way.
func (h *FsHandle) ReadDir(ctx context.Context, limit *uint32) ([]FsEntry, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	raw, err := h.inner.ReadDir(ctx, limit)
	if err != nil {
		return nil, wrapFFI(err)
	}
	entries := make([]FsEntry, len(raw))
	for i, e := range raw {
		entries[i] = fsEntryFromFFI(e)
	}
	return entries, nil
}
