//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"fmt"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

func TestHostSecretStoreLaunchResolution(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MSB_HOME", home)
	t.Setenv("MSB_SECRET_STORE", "file")
	store, err := microsandbox.SecretLocal()
	if err != nil {
		t.Fatal(err)
	}
	const reference = "integration/proxy-password"
	const value = "proxy-secret-value"
	if err := store.Set(reference, value); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Remove(reference) })

	ctx := integrationCtx(t)
	name := fmt.Sprintf("secret-store-%d", time.Now().UnixNano())
	sb, err := microsandbox.CreateSandbox(ctx, name,
		microsandbox.WithImage("alpine:3.19"),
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
		_ = microsandbox.RemoveSandbox(stopCtx, name)
	})
}
