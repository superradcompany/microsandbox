package microsandbox

import (
	"context"
	"errors"
)

// ReadDir returns the next batch of entries from an open directory handle.
//
// Each call advances the handle's directory cursor, so call it repeatedly
// until it returns an empty slice; concatenating the batches yields every
// entry exactly once. A nil limit uses the guest default batch size. A
// non-nil limit, including zero, is passed through unchanged; the guest
// decides how a zero limit is handled.
//
// A cancelled read may reach the guest after the caller stops waiting. That
// advances the cursor past a batch the caller never received, so later reads
// on the same handle return ErrFilesystem and the caller must reopen the
// directory to restart the listing.
//
// Only a directory handle returns entries; a file handle surfaces the guest
// error. After Close, ReadDir returns ErrInvalidHandle. A nil or zero-value
// handle is invalid in the same way.
func (h *FsHandle) ReadDir(ctx context.Context, limit *uint32) ([]FsEntry, error) {
	if err := h.requireOpen(); err != nil {
		return nil, err
	}
	if h.dirCursorUncertain.Load() {
		return nil, &Error{
			Kind:    ErrFilesystem,
			Message: "directory handle cursor is unreliable after a cancelled read; reopen the directory to restart the listing",
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, wrapFFI(err)
	}
	raw, err := h.inner.ReadDir(ctx, limit)
	if err != nil {
		h.noteDirReadError(err)
		return nil, wrapFFI(err)
	}
	entries := make([]FsEntry, len(raw))
	for i, e := range raw {
		entries[i] = fsEntryFromFFI(e)
	}
	return entries, nil
}

// noteDirReadError poisons the cursor when the read may have reached the guest
// but its result was abandoned by cancellation.
func (h *FsHandle) noteDirReadError(err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		IsKind(err, ErrCancelled) {
		h.dirCursorUncertain.Store(true)
	}
}
