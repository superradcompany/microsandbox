package microsandbox

import (
	"context"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestFsHandleReadAtClosed(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if _, err := h.ReadAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("ReadAt = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if _, err := zero.ReadAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value ReadAt = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if _, err := p.ReadAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil ReadAt = %v, want ErrInvalidHandle", err)
	}
}

func TestFsHandleWriteAtRejectsAppendHandle(t *testing.T) {
	h := FsHandle{inner: new(ffi.FsHandleHandle), append: true}
	err := h.WriteAt(context.Background(), 0, []byte("x"))
	if !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("WriteAt on append handle = %v, want ErrUnsupportedOperation", err)
	}
}

func TestFsHandleWriteAtClosed(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if err := h.WriteAt(context.Background(), 0, []byte("x")); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("WriteAt = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if err := zero.WriteAt(context.Background(), 0, []byte("x")); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value WriteAt = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if err := p.WriteAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil WriteAt = %v, want ErrInvalidHandle", err)
	}
}
