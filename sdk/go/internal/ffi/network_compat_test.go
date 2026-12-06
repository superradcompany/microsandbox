//go:build network_compat

package ffi

import (
	"os"
	"strings"
	"testing"
)

// Load an older binding in its own process because the native handle is global.
func TestNetworkModificationRefusesOlderNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_OLD_NETWORK_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating live network modification")
	}
	if err := Load(path); err != nil {
		t.Fatal(err)
	}
	if err := RequireNetworkModification(); err == nil || !strings.Contains(err.Error(), "updated native library") {
		t.Fatalf("unexpected result for an unsupported network edit: %v", err)
	}
}
