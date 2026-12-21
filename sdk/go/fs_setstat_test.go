package microsandbox

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestBuildFFIFsSetAttrsConvertsTimesAndCopiesFields(t *testing.T) {
	mode := uint32(0o640)
	uid := uint32(1234)
	gid := uint32(5678)
	size := uint64(42)
	// Sub-second precision must be truncated to whole Unix seconds.
	accessTime := time.Unix(1_700_000_000, 500_000_000)
	modTime := time.Unix(1_700_000_050, 999_999_999)

	got := buildFFIFsSetAttrs(FsSetAttrs{
		Mode:       &mode,
		UID:        &uid,
		GID:        &gid,
		Size:       &size,
		AccessTime: &accessTime,
		ModTime:    &modTime,
	})

	if got.Atime == nil || *got.Atime != accessTime.Unix() {
		t.Fatalf("Atime = %v, want %d", got.Atime, accessTime.Unix())
	}
	if got.Mtime == nil || *got.Mtime != modTime.Unix() {
		t.Fatalf("Mtime = %v, want %d", got.Mtime, modTime.Unix())
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"mode":416,"uid":1234,"gid":5678,"size":42,"atime":1700000000,"mtime":1700000050}`
	if string(raw) != want {
		t.Fatalf("json = %s, want %s", raw, want)
	}
}

func TestBuildFFIFsSetAttrsOmitsNilFields(t *testing.T) {
	mode := uint32(0o600)
	got := buildFFIFsSetAttrs(FsSetAttrs{Mode: &mode})
	if got.UID != nil || got.GID != nil || got.Size != nil || got.Atime != nil || got.Mtime != nil {
		t.Fatalf("nil fields became non-nil: %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if want := `{"mode":384}`; string(raw) != want {
		t.Fatalf("json = %s, want %s", raw, want)
	}
}

func TestBuildFFIFsSetAttrsEmitsPointerToZeroFields(t *testing.T) {
	// Set size 0 and the Unix epoch are real requests, not "leave unchanged":
	// omitempty must not drop a non-nil pointer merely because it points at 0.
	size := uint64(0)
	epoch := time.Unix(0, 0)
	got := buildFFIFsSetAttrs(FsSetAttrs{
		Size:       &size,
		AccessTime: &epoch,
		ModTime:    &epoch,
	})
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if want := `{"size":0,"atime":0,"mtime":0}`; string(raw) != want {
		t.Fatalf("json = %s, want %s", raw, want)
	}
}

func TestFsSetAttrsZeroValueDetection(t *testing.T) {
	if !(FsSetAttrs{}).isZero() {
		t.Fatal("zero FsSetAttrs was not detected as a no-op")
	}
	mode := uint32(0o644)
	if (FsSetAttrs{Mode: &mode}).isZero() {
		t.Fatal("non-zero FsSetAttrs was detected as a no-op")
	}
}

func TestSandboxFSOpsSetStatZeroAttrsSkipsNativeCall(t *testing.T) {
	// A zero attrs value must return before reaching the sandbox or the native
	// library, so an unset receiver still succeeds.
	var fs SandboxFSOps
	if err := fs.SetStat(context.Background(), "/tmp/setstat-zero", true, FsSetAttrs{}); err != nil {
		t.Fatalf("SetStat zero attrs = %v, want nil", err)
	}
}

func TestFsHandleSetStatZeroAttrsIsNoOp(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	if err := h.SetStat(context.Background(), FsSetAttrs{}); err != nil {
		t.Fatalf("SetStat zero attrs = %v, want nil", err)
	}
}

func TestFsHandleSetStatClosedReturnsInvalidHandle(t *testing.T) {
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	// The closed check runs before the zero-attr shortcut, so even a no-op
	// attrs value must report the invalid handle.
	if err := h.SetStat(context.Background(), FsSetAttrs{}); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("SetStat on closed handle = %v, want ErrInvalidHandle", err)
	}
	// A non-zero attrs value must also stop at requireOpen instead of trying
	// to dispatch to a handle that no longer exists.
	mode := uint32(0o600)
	if err := h.SetStat(context.Background(), FsSetAttrs{Mode: &mode}); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("SetStat with attrs on closed handle = %v, want ErrInvalidHandle", err)
	}

	var zero FsHandle
	if err := zero.SetStat(context.Background(), FsSetAttrs{}); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value SetStat = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if err := p.SetStat(context.Background(), FsSetAttrs{}); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil SetStat = %v, want ErrInvalidHandle", err)
	}
}
