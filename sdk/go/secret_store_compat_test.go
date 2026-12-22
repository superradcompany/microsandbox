//go:build surface_compat

package microsandbox

import (
	"os"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestHostSecretStoreRefusesOlderNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating the host secret-store marker")
	}
	// Keep the older library on the file backend even if it cannot honor the
	// marker, so this test can never reach the developer keyring.
	t.Setenv("MSB_SECRET_STORE", "file")
	if err := ffi.Load(path); err != nil {
		t.Fatal(err)
	}
	if _, err := SecretLocal(); !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("SecretLocal = %v, want ErrUnsupportedOperation", err)
	}
	local, err := NewLocalContext(LocalOptions{Home: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	store := local.Secrets()
	if err := store.Set("team/api-key", "value"); !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Set = %v, want ErrUnsupportedOperation", err)
	}
	if err := store.Verify("team/api-key"); !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Verify = %v, want ErrUnsupportedOperation", err)
	}
	if err := store.Remove("team/api-key"); !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Remove = %v, want ErrUnsupportedOperation", err)
	}
	if _, err := store.Status(); !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Status = %v, want ErrUnsupportedOperation", err)
	}
}
