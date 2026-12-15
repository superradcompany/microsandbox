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

func TestFsHandleWriteStreamAtRejectsAppendHandle(t *testing.T) {
	h := FsHandle{inner: new(ffi.FsHandleHandle), append: true}
	_, err := h.WriteStreamAt(context.Background(), 0, nil)
	if !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("WriteStreamAt on append handle = %v, want ErrUnsupportedOperation", err)
	}
}

func TestFsWriteStreamRejectsChunksPastBound(t *testing.T) {
	remaining := uint64(2)
	stream := FsWriteStream{remaining: &remaining}
	if err := stream.checkBound(2); err != nil {
		t.Fatalf("checkBound(2) = %v, want nil", err)
	}
	if err := stream.WriteCtx(context.Background(), []byte("XYZ")); !IsKind(err, ErrInvalidArgument) {
		t.Fatalf("WriteCtx oversized chunk = %v, want ErrInvalidArgument", err)
	}
	if remaining != 2 {
		t.Fatalf("remaining = %d, want 2 after a rejected chunk", remaining)
	}
	stream.consumeBound(2)
	if remaining != 0 {
		t.Fatalf("remaining = %d, want 0", remaining)
	}
}

func TestFsWriteStreamZeroBoundRejectsAnyData(t *testing.T) {
	remaining := uint64(0)
	stream := FsWriteStream{remaining: &remaining}
	if err := stream.checkBound(0); err != nil {
		t.Fatalf("checkBound(0) = %v, want nil", err)
	}
	if err := stream.WriteCtx(context.Background(), []byte("x")); !IsKind(err, ErrInvalidArgument) {
		t.Fatalf("WriteCtx on zero-bound stream = %v, want ErrInvalidArgument", err)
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
