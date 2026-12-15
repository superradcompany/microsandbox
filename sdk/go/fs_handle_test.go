package microsandbox

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestBuildFFIFsOpenOptionsCopiesEveryField(t *testing.T) {
	mode := uint32(0o640)
	user := "1000:1000"
	got := buildFFIFsOpenOptions(FsOpenOptions{
		Read:      true,
		Write:     true,
		Append:    true,
		Create:    true,
		Truncate:  true,
		CreateNew: true,
		Mode:      &mode,
		User:      &user,
	})
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"read":true,"write":true,"append":true,"create":true,"truncate":true,"create_new":true,"mode":416,"user":"1000:1000"}`
	if string(raw) != want {
		t.Fatalf("json = %s, want %s", raw, want)
	}
}

func TestBuildFFIFsOpenOptionsOmitsNilModeAndUser(t *testing.T) {
	raw, err := json.Marshal(buildFFIFsOpenOptions(FsOpenOptions{Read: true}))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	want := `{"read":true,"write":false,"append":false,"create":false,"truncate":false,"create_new":false}`
	if string(raw) != want {
		t.Fatalf("json = %s, want %s", raw, want)
	}
}

func TestFsHandleAfterCloseReturnsInvalidHandle(t *testing.T) {
	// Keep a live inner handle so the closed flag, not the nil check, is what
	// rejects the operation.
	h := FsHandle{inner: new(ffi.FsHandleHandle)}
	h.closed.Store(true)
	if err := h.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	if _, err := h.Stat(context.Background()); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Stat = %v, want ErrInvalidHandle", err)
	}
}

func TestFsHandleZeroValueIsSafeAndInvalid(t *testing.T) {
	var h FsHandle
	if err := h.Close(); err != nil {
		t.Fatalf("zero-value Close = %v", err)
	}
	if _, err := h.Stat(context.Background()); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("zero-value Stat = %v, want ErrInvalidHandle", err)
	}

	var p *FsHandle
	if err := p.Close(); err != nil {
		t.Fatalf("nil Close = %v", err)
	}
	if _, err := p.Stat(context.Background()); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("nil Stat = %v, want ErrInvalidHandle", err)
	}
}
