package microsandbox

import (
	"context"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestFsHandleReadStreamAtClosed(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if _, err := h.ReadStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("ReadStreamAt = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if _, err := zero.ReadStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value ReadStreamAt = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if _, err := p.ReadStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil ReadStreamAt = %v, want ErrInvalidHandle", err)
	}
}

func TestFsHandleWriteStreamAtClosed(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if _, err := h.WriteStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("WriteStreamAt = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if _, err := zero.WriteStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value WriteStreamAt = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if _, err := p.WriteStreamAt(context.Background(), 0, nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil WriteStreamAt = %v, want ErrInvalidHandle", err)
	}
}
