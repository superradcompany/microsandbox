//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

func TestHostSecretStoreLaunchResolution(t *testing.T) {
	// Keep the home short enough for Unix-domain runtime sockets.
	tempRoot := "/tmp"
	if runtime.GOOS == "windows" {
		tempRoot = os.TempDir()
	}
	home, err := os.MkdirTemp(tempRoot, "msb-secrets-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })

	t.Setenv("MSB_SECRET_STORE", "file")
	local, err := microsandbox.NewLocalContext(microsandbox.LocalOptions{
		Home:       home,
		ConfigPath: filepath.Join(home, "config.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	store := local.Secrets()
	status, err := store.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Mode != microsandbox.SecretStoreModeFile || status.FileDir != filepath.Join(home, "secrets") {
		t.Fatalf("expected a file store in %s, got %+v", home, status)
	}

	const reference = "integration/proxy-password"
	const value = "proxy-secret-value"
	if err := store.Set(reference, value); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Remove(reference) })

	ctx := integrationCtx(t)
	name := fmt.Sprintf("secret-store-%d", time.Now().UnixNano())
	sb, err := local.Sandboxes().Create(ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithProxy(
			microsandbox.HTTPConnectProxy("127.0.0.1:3128").
				Credentials("proxy-user", microsandbox.SecretSourceStore(reference)),
		),
	)
	if err != nil {
		t.Fatalf("create with stored proxy credential: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
		_ = local.Sandboxes().Remove(stopCtx, name)
	})
}
