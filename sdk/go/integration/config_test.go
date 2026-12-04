//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestSDKVersion is a smoke check on the synchronous SDKVersion accessor.
func TestSDKVersion(t *testing.T) {
	v := microsandbox.SDKVersion()
	if v == "" {
		t.Error("SDKVersion: empty string")
	}
	if !strings.Contains(v, ".") {
		t.Errorf("SDKVersion: %q does not look like semver", v)
	}
}

// TestRuntimeVersion verifies that the loaded library reports a non-empty
// version that the SDK recognises.
func TestRuntimeVersion(t *testing.T) {
	v, err := microsandbox.RuntimeVersion()
	if err != nil {
		t.Fatalf("RuntimeVersion: %v", err)
	}
	if v == "" {
		t.Error("RuntimeVersion: empty")
	}
	t.Logf("runtime version: %s, sdk version: %s", v, microsandbox.SDKVersion())
}

// TestConfigOptionsRoundTrip verifies non-conflicting configuration options
// (shell, entrypoint, init=auto, log_level, lifecycle timeouts, scripts, and
// pull policy) round-trip through ConfigJSON and parsed Config on one VM boot.
func TestConfigOptionsRoundTrip(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-config-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithShell("/bin/sh"),
		microsandbox.WithEntrypoint("/bin/sh", "-c", "echo hi"),
		microsandbox.WithInit(microsandbox.Init.Auto()),
		microsandbox.WithLogLevel(microsandbox.LogLevelInfo),
		microsandbox.WithMaxDuration(2*time.Hour),
		microsandbox.WithIdleTimeout(30*time.Minute),
		microsandbox.WithScripts(map[string]string{
			"hello": "echo hello-from-script",
			"date":  "date +%Y",
		}),
		microsandbox.WithPullPolicy(microsandbox.PullPolicyIfMissing),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
		_ = microsandbox.RemoveSandbox(stopCtx, name)
	})

	h, err := microsandbox.GetSandbox(ctx, name)
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	defer h.Close()

	cfgJSON := liveConfigJSON(t, ctx, h)
	if !strings.Contains(cfgJSON, `"shell"`) || !strings.Contains(cfgJSON, "/bin/sh") {
		t.Errorf("Shell not visible in ConfigJSON: %s", cfgJSON)
	}
	if !strings.Contains(cfgJSON, "echo hi") || !strings.Contains(cfgJSON, "entrypoint") {
		t.Errorf("Entrypoint not visible in ConfigJSON: %s", cfgJSON)
	}
	if !strings.Contains(cfgJSON, `"auto"`) {
		t.Errorf("Init.Auto not visible in ConfigJSON: %s", cfgJSON)
	}
	if !strings.Contains(cfgJSON, `"info"`) {
		t.Errorf("LogLevel not in ConfigJSON: %s", cfgJSON)
	}
	if !strings.Contains(cfgJSON, "hello-from-script") {
		t.Errorf("scripts not visible in ConfigJSON: %s", cfgJSON)
	}

	parsed, err := h.Config(ctx)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	var init struct {
		Cmd string `json:"cmd"`
	}
	if err := json.Unmarshal(parsed.Spec.Init, &init); err != nil {
		t.Fatalf("decode inspected init: %v", err)
	}
	if init.Cmd != "auto" {
		t.Errorf("Init.Auto not visible in parsed Config: %+v", parsed.Spec.Init)
	}
	for field, want := range map[string]float64{"max_duration_secs": 7200, "idle_timeout_secs": 1800} {
		if got := parsed.Spec.Lifecycle[field]; got != want {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}
}

// TestWithQuietLogsClearsLogLevel verifies that WithQuietLogs results in
// a null log_level in the persisted ConfigJSON (quiet is a "clear the
// level" intent, not its own field). Also checks PullPolicyNever once the
// image is cached.
func TestWithQuietLogsClearsLogLevel(t *testing.T) {
	// Ensure goIntegrationImage is cached before exercising PullPolicyNever
	// even if this test is run standalone via -run.
	_ = sharedTestSandbox(t)
	ctx := integrationCtx(t)
	name := "go-sdk-quiet-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithQuietLogs(),
		microsandbox.WithPullPolicy(microsandbox.PullPolicyNever),
	)
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	h, err := microsandbox.GetSandbox(ctx, name)
	if err != nil {
		t.Fatalf("GetSandbox: %v", err)
	}
	cfg := liveConfigJSON(t, ctx, h)
	if !strings.Contains(cfg, `"log_level":null`) {
		t.Errorf("expected log_level:null in ConfigJSON, got: %s", cfg)
	}
}

func TestContextRejectsFractionalLifecycleLimits(t *testing.T) {
	sandboxes, err := microsandbox.SandboxLocal()
	if err != nil {
		t.Fatal(err)
	}
	ctx := integrationCtx(t)
	check := func(method string, err error) {
		t.Helper()
		if !microsandbox.IsKind(err, microsandbox.ErrInvalidConfig) || !strings.Contains(err.Error(), "whole number of seconds") {
			t.Errorf("%s returned %v, want a whole-second validation error", method, err)
		}
	}

	create := microsandbox.WithIdleTimeout(1500 * time.Millisecond)
	restore := microsandbox.WithRestoreMaxDuration(time.Nanosecond)
	_, err = sandboxes.Create(ctx, "invalid-duration", create)
	check("create", err)
	_, err = sandboxes.ConnectOrCreate(ctx, "invalid-duration", create)
	check("connect or create", err)
	_, created := sandboxes.CreateWithProgress(ctx, "invalid-duration", create)
	check("create with progress", (<-created).Err)
	_, err = sandboxes.Restore(ctx, "missing-snapshot", "invalid-duration", restore)
	check("restore", err)
	_, restored := sandboxes.RestoreWithProgress(ctx, "missing-snapshot", "invalid-duration", restore)
	check("restore with progress", (<-restored).Err)
}
