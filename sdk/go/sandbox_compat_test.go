//go:build surface_compat

package microsandbox

import (
	"context"
	"os"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func requireOlderSandboxLibrary(t *testing.T) {
	t.Helper()
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires an older native library via MSB_OLD_SURFACE_NATIVE")
	}
	if err := ffi.Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestSandboxRlimitsRefuseOlderLibraryBeforeProgress(t *testing.T) {
	requireOlderSandboxLibrary(t)
	events, results := CreateSandboxWithProgress(context.Background(), "rlimit-compat",
		WithImage("alpine"),
		WithSandboxRlimits(Rlimit{Resource: RlimitNofile, Soft: 4096, Hard: 4096}))
	for range events {
		t.Fatal("progress event arrived before the capability check")
	}
	if result := <-results; !IsKind(result.Err, ErrUnsupportedOperation) {
		t.Fatalf("result = %v, want ErrUnsupportedOperation", result.Err)
	}
}

func TestSandboxSecretPassthroughRefusesOlderLibraryBeforeProgress(t *testing.T) {
	requireOlderSandboxLibrary(t)
	events, results := CreateSandboxWithProgress(context.Background(), "secret-passthrough-compat",
		WithImage("alpine"), WithSecretDefaults(SecretDefaults{AllowPlaceholdersFor: []string{"api.anthropic.com"}}))
	for range events {
		t.Fatal("progress event arrived before the capability check")
	}
	if result := <-results; !IsKind(result.Err, ErrUnsupportedOperation) {
		t.Fatalf("result = %v, want ErrUnsupportedOperation", result.Err)
	}
}

func TestSandboxesConnectOrCreateRejectsSandboxRlimits(t *testing.T) {
	requireOlderSandboxLibrary(t)
	local, err := NewLocalContext(LocalOptions{Home: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = local.Sandboxes().ConnectOrCreate(context.Background(), "rlimit-compat",
		WithSandboxRlimits(Rlimit{Resource: RlimitNofile, Soft: 4096, Hard: 4096}))
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestSandboxesCreateWithProgressRefusesBeforeProgress(t *testing.T) {
	requireOlderSandboxLibrary(t)
	local, err := NewLocalContext(LocalOptions{Home: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	events, results := local.Sandboxes().CreateWithProgress(context.Background(), "rlimit-compat",
		WithImage("alpine"),
		WithSandboxRlimits(Rlimit{Resource: RlimitNofile, Soft: 4096, Hard: 4096}))
	for range events {
		t.Fatal("progress event arrived before the capability check")
	}
	if result := <-results; !IsKind(result.Err, ErrUnsupportedOperation) {
		t.Fatalf("result = %v, want ErrUnsupportedOperation", result.Err)
	}
}

func TestNetworkInterfaceOverridesRefuseOlderLibraryBeforeProgress(t *testing.T) {
	requireOlderSandboxLibrary(t)
	mac := "02:4d:53:42:00:01"
	events, results := CreateSandboxWithProgress(context.Background(), "interface-compat",
		WithImage("alpine"),
		WithNetwork(&NetworkConfig{Interface: &InterfaceOverrides{MAC: &mac}}))
	for range events {
		t.Fatal("progress event arrived before the capability check")
	}
	if result := <-results; !IsKind(result.Err, ErrUnsupportedOperation) {
		t.Fatalf("result = %v, want ErrUnsupportedOperation", result.Err)
	}
}

func TestSandboxesCreateWithProgressRefusesInterfaceBeforeProgress(t *testing.T) {
	requireOlderSandboxLibrary(t)
	local, err := NewLocalContext(LocalOptions{Home: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mtu := uint16(9000)
	events, results := local.Sandboxes().CreateWithProgress(context.Background(), "interface-compat",
		WithImage("alpine"),
		WithNetwork(&NetworkConfig{Interface: &InterfaceOverrides{MTU: &mtu}}))
	for range events {
		t.Fatal("progress event arrived before the capability check")
	}
	if result := <-results; !IsKind(result.Err, ErrUnsupportedOperation) {
		t.Fatalf("result = %v, want ErrUnsupportedOperation", result.Err)
	}
}
