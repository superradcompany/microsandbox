package microsandbox

import (
	"context"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestFsHandleReadDirClosed(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if _, err := h.ReadDir(context.Background(), nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("ReadDir = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if _, err := zero.ReadDir(context.Background(), nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value ReadDir = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if _, err := p.ReadDir(context.Background(), nil); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil ReadDir = %v, want ErrInvalidHandle", err)
	}
}
