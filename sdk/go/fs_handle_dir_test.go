package microsandbox

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestFsHandleReadDirRejectsUncertainCursor(t *testing.T) {
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.dirCursorUncertain.Store(true)
	_, err := h.ReadDir(context.Background(), nil)
	if !IsKind(err, ErrFilesystem) {
		t.Fatalf("ReadDir with uncertain cursor = %v, want ErrFilesystem", err)
	}
	if !strings.Contains(err.Error(), "reopen the directory") {
		t.Fatalf("ReadDir error = %v, want reopen guidance", err)
	}
}

func TestFsHandleReadDirNotesCancellation(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "canceled", err: context.Canceled, want: true},
		{name: "deadline", err: context.DeadlineExceeded, want: true},
		{name: "guest", err: errors.New("guest failure"), want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var h FsHandle
			h.noteDirReadError(test.err)
			if got := h.dirCursorUncertain.Load(); got != test.want {
				t.Fatalf("uncertain = %v, want %v", got, test.want)
			}
		})
	}
}

func TestFsHandleReadDirRecognizesCancellationBeforeDispatch(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()

	for _, ctx := range []context.Context{cancelled, expired} {
		t.Run(ctx.Err().Error(), func(t *testing.T) {
			h := FsHandle{inner: new(ffi.FsHandleHandle)}
			_, err := h.ReadDir(ctx, nil)
			if !IsKind(err, ErrCancelled) || !errors.Is(err, ctx.Err()) {
				t.Fatalf("ReadDir = %v, want ErrCancelled wrapping %v", err, ctx.Err())
			}
			if h.dirCursorUncertain.Load() {
				t.Fatal("cancellation before dispatch must leave the cursor usable")
			}
		})
	}
}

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
