//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

var goIntegrationImage = getenv("MICROSANDBOX_GO_INTEGRATION_IMAGE", "ghcr.io/superradcompany/ci/alpine")

const (
	// The self-hosted Linux runner can occasionally boot a guest that never
	// reaches agentd's core.ready event. Keep the per-test budget large enough
	// for bounded retries while the package-level go test timeout remains the
	// final guardrail.
	integrationTestTimeout = 12 * time.Minute
	createSandboxAttempts  = 3
)

// TestMain ensures the microsandbox runtime is loaded once before any
// integration test runs. Without this every test would fail with
// ErrLibraryNotLoaded.
func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := microsandbox.EnsureRuntime(ctx, microsandbox.RuntimeConfig{}, microsandbox.InstallOptions{}); err != nil {
		fmt.Fprintf(os.Stderr, "microsandbox: EnsureRuntime: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	if sharedSandboxInst != nil {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = sharedSandboxInst.Stop(stopCtx)
		_ = sharedSandboxInst.Close()
		_ = microsandbox.RemoveSandbox(stopCtx, sharedSandboxInst.Name())
		stopCancel()
	}
	if code != 0 {
		logIntegrationRuntimeFailures()
	}
	os.Exit(code)
}

// Include successfully booted VMs too: a listener can fail after core.ready.
// CI supplies an isolated MSB_HOME; never fall back to the user's default home.
func logIntegrationRuntimeFailures() {
	home := os.Getenv("MSB_HOME")
	if home == "" {
		return
	}
	paths, _ := filepath.Glob(filepath.Join(home, "sandboxes", "*", "logs", "runtime.log"))
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		info, err := file.Stat()
		if err == nil {
			const tailBytes = 16 * 1024
			if info.Size() > tailBytes {
				_, _ = file.Seek(-tailBytes, io.SeekEnd)
			}
			fmt.Fprintf(os.Stderr, "\n--- integration runtime log: %s ---\n", path)
			_, _ = io.CopyN(os.Stderr, file, tailBytes)
		}
		_ = file.Close()
	}
}

// integrationCtx returns a context with a generous timeout for VM boot.
func integrationCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), integrationTestTimeout)
	t.Cleanup(cancel)
	return ctx
}

func createSandbox(
	t *testing.T,
	ctx context.Context,
	name string,
	opts ...microsandbox.SandboxOption,
) (*microsandbox.Sandbox, error) {
	t.Helper()

	var lastErr error
	for attempt := 1; attempt <= createSandboxAttempts; attempt++ {
		sb, err := microsandbox.CreateSandbox(ctx, name, opts...)
		if err == nil {
			return sb, nil
		}
		lastErr = err
		if !isAgentRelayTimeout(err) || attempt == createSandboxAttempts {
			return nil, err
		}

		t.Logf(
			"CreateSandbox(%q) hit agent-relay boot timeout on attempt %d/%d; retrying",
			name,
			attempt,
			createSandboxAttempts,
		)
		cleanupFailedCreate(t, name)
		if err := sleepBeforeRetry(ctx, attempt); err != nil {
			return nil, err
		}
	}

	return nil, lastErr
}

func isAgentRelayTimeout(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "timed out waiting for agent relay") ||
		strings.Contains(msg, "timed out waiting for core.ready")
}

func cleanupFailedCreate(t *testing.T, name string) {
	t.Helper()

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if h, err := microsandbox.GetSandbox(cleanupCtx, name); err == nil {
		_ = h.Kill(cleanupCtx, microsandbox.WithKillTimeout(10*time.Second))
		_ = h.Destroy(cleanupCtx)
		return
	}

	_ = microsandbox.RemoveSandbox(cleanupCtx, name)
}

func sleepBeforeRetry(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(attempt) * time.Second)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

var (
	sharedSandboxOnce sync.Once
	sharedSandboxInst *microsandbox.Sandbox
	sharedSandboxErr  error
)

// sharedTestSandbox returns a package-wide default sandbox lazily booted once
// and torn down at the end of TestMain. Use this for tests that only exercise
// exec/fs/metrics/logs/dry-run against a running default sandbox without
// stopping, closing, or mutating sandbox lifecycle state.
func sharedTestSandbox(t *testing.T) *microsandbox.Sandbox {
	t.Helper()
	sharedSandboxOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), integrationTestTimeout)
		defer cancel()
		sharedSandboxInst, sharedSandboxErr = createSandbox(
			t,
			ctx,
			"go-sdk-shared",
			microsandbox.WithImage(goIntegrationImage),
		)
	})
	if sharedSandboxErr != nil {
		t.Fatalf("sharedTestSandbox: %v", sharedSandboxErr)
	}
	return sharedSandboxInst
}

// newTestSandbox creates a sandbox named after the test and registers cleanup.
func newTestSandbox(t *testing.T) *microsandbox.Sandbox {
	t.Helper()
	ctx := integrationCtx(t)
	name := "go-sdk-test-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	sb, err := createSandbox(t, ctx, name, microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})
	return sb
}

// TestCreateSandboxAndClose verifies that a sandbox can be created and its handle
// released without error. The name is available in ListSandboxes immediately
// after creation.
func TestCreateSandboxAndClose(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-lifecycle-" + t.Name()
	sb, err := createSandbox(t, ctx, name, microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if sb.Name() != name {
		t.Errorf("Name() = %q, want %q", sb.Name(), name)
	}

	page, err := microsandbox.ListSandboxes(ctx)
	if err != nil {
		t.Fatalf("ListSandboxes: %v", err)
	}
	found := false
	for _, h := range page.Sandboxes {
		if h.Name() == name {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("sandbox %q not found in ListSandboxes result", name)
	}

	if err := sb.Stop(ctx); err != nil {
		t.Errorf("Stop: %v", err)
	}
	if err := sb.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestCloseTwiceReturnsErrInvalidHandle verifies that calling Close a second
// time after a successful first Close returns ErrInvalidHandle.
func TestCloseTwiceReturnsErrInvalidHandle(t *testing.T) {
	sb := newTestSandbox(t)
	ctx := integrationCtx(t)

	if err := sb.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if err := sb.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	err := sb.Close()
	if err == nil {
		t.Fatal("second Close should return an error")
	}
	if !microsandbox.IsKind(err, microsandbox.ErrInvalidHandle) {
		t.Errorf("second Close: want ErrInvalidHandle, got %v", err)
	}
}

// TestGetSandboxNotFound verifies that GetSandbox on a missing name returns
// ErrSandboxNotFound.
func TestGetSandboxNotFound(t *testing.T) {
	ctx := integrationCtx(t)
	_, err := microsandbox.GetSandbox(ctx, "does-not-exist-xyz")
	if err == nil {
		t.Fatal("expected error for missing sandbox")
	}
	if !microsandbox.IsKind(err, microsandbox.ErrSandboxNotFound) {
		t.Errorf("want ErrSandboxNotFound, got %v", err)
	}
}

// TestExecSuccess runs a command that exits 0 and checks stdout.
func TestExecSuccess(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Exec(ctx, "echo", []string{"hello"})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !out.Success() {
		t.Errorf("expected exit 0, got %d", out.ExitCode())
	}
	if !strings.Contains(out.Stdout(), "hello") {
		t.Errorf("stdout %q does not contain 'hello'", out.Stdout())
	}
}

// TestExecNonZeroExitNotAnError verifies that a non-zero exit is not a Go error.
func TestExecNonZeroExitNotAnError(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Exec(ctx, "/bin/sh", []string{"-c", "exit 42"})
	if err != nil {
		t.Fatalf("Exec returned Go error for non-zero exit: %v", err)
	}
	if out.ExitCode() != 42 {
		t.Errorf("ExitCode: got %d, want 42", out.ExitCode())
	}
	if out.Success() {
		t.Error("Success() should be false for exit 42")
	}
}

// TestShell runs a shell command and verifies the output.
func TestShell(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Shell(ctx, "echo go-sdk-ok")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), "go-sdk-ok") {
		t.Errorf("stdout %q does not contain 'go-sdk-ok'", out.Stdout())
	}
}

// TestExecTimeout verifies that a long-running command returns ErrExecTimeout
// when a per-command timeout is set.
func TestExecTimeout(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	_, err := sb.Shell(ctx, "sleep 60", microsandbox.WithExecTimeout(250*time.Millisecond))
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if !microsandbox.IsKind(err, microsandbox.ErrExecTimeout) {
		t.Errorf("want ErrExecTimeout, got %v", err)
	}
}

// TestFsWriteAndRead writes a file into the sandbox and reads it back.
func TestFsWriteAndRead(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	content := "microsandbox go sdk test\n"
	if err := fs.WriteString(ctx, "/tmp/go-sdk.txt", content); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	got, err := fs.ReadString(ctx, "/tmp/go-sdk.txt")
	if err != nil {
		t.Fatalf("ReadString: %v", err)
	}
	if got != content {
		t.Errorf("got %q, want %q", got, content)
	}
}

// TestFsList verifies that a known path appears in the directory listing.
func TestFsList(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	if err := fs.WriteString(ctx, "/tmp/list-test.txt", "x"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	entries, err := fs.List(ctx, "/tmp")
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	found := false
	for _, e := range entries {
		if strings.HasSuffix(e.Path, "list-test.txt") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("list-test.txt not found in /tmp listing: %v", entries)
	}
}

// TestFsStat verifies that stat returns non-zero size for a written file.
func TestFsStat(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	data := "stat test data"
	if err := fs.WriteString(ctx, "/tmp/stat-test.txt", data); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	st, err := fs.Stat(ctx, "/tmp/stat-test.txt")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if st.Size <= 0 {
		t.Errorf("expected positive size, got %d", st.Size)
	}
	if st.IsDir {
		t.Error("file should not be reported as directory")
	}
}

// TestMetrics verifies that Metrics returns a non-zero uptime after exec.
// Poll briefly in case the shared sandbox booted less than 1s ago.
func TestMetrics(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	if _, err := sb.Shell(ctx, "true"); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		m, err := sb.Metrics(ctx)
		if err != nil {
			t.Fatalf("Metrics: %v", err)
		}
		if m.Uptime > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected positive Uptime, got %v", m.Uptime)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestVolumeLifecycle creates a volume, lists it, then removes it.
func TestVolumeLifecycle(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-vol-" + t.Name()

	vol, err := microsandbox.CreateVolume(ctx, name)
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if vol.Name() != name {
		t.Errorf("Name() = %q, want %q", vol.Name(), name)
	}

	vols, err := microsandbox.ListVolumes(ctx)
	if err != nil {
		t.Fatalf("ListVolumes: %v", err)
	}
	found := false
	for _, v := range vols {
		if v.Name() == name {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("volume %q not found in ListVolumes", name)
	}

	if err := vol.Destroy(ctx); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	t.Cleanup(func() {
		// Best-effort cleanup if the test failed before Remove.
		_ = microsandbox.RemoveVolume(context.Background(), name)
	})
}

// TestVolumeAlreadyExists verifies that creating a duplicate volume returns
// ErrVolumeAlreadyExists.
func TestVolumeAlreadyExists(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-dupvol-" + t.Name()

	vol, err := microsandbox.CreateVolume(ctx, name)
	if err != nil {
		t.Fatalf("first CreateVolume: %v", err)
	}
	t.Cleanup(func() { _ = vol.Destroy(context.Background()) })

	_, err = microsandbox.CreateVolume(ctx, name)
	if err == nil {
		t.Fatal("expected error for duplicate volume")
	}
	if !microsandbox.IsKind(err, microsandbox.ErrVolumeAlreadyExists) {
		t.Errorf("want ErrVolumeAlreadyExists, got %v", err)
	}
}

// TestExecCtxCancel verifies that cancelling the context while a command is
// running causes Exec to return ctx.Err() promptly. The documented behaviour
// is that the Rust side continues to completion in the background; we only
// assert on the Go-visible outcome.
func TestExecCtxCancel(t *testing.T) {
	sb := sharedTestSandbox(t)

	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := sb.Shell(ctx, "sleep 60")
		errc <- err
	}()

	// Give the call time to reach the Rust side before cancelling.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected error after ctx cancel")
		}
		if !strings.Contains(err.Error(), "context canceled") {
			t.Errorf("expected context canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Exec did not return after ctx cancel within 5s")
	}
}

// ---------------------------------------------------------------------------
// Detached mode
// ---------------------------------------------------------------------------

// TestDetachedSandboxOutlivesHandle verifies that a detached sandbox is still
// listed after its handle is released, and can be reattached via GetSandbox.
func TestDetachedSandboxOutlivesHandle(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-detached-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithDetached(),
	)
	if err != nil {
		t.Fatalf("CreateSandbox detached: %v", err)
	}
	// Detached creation already relinquishes cleanup. Detach is harmless and
	// Close releases the still-valid native handle without stopping the VM.
	if err := sb.Detach(ctx); err != nil {
		t.Fatalf("Detach: %v", err)
	}

	if err := sb.Close(); err != nil {
		t.Fatalf("Close after detach: %v", err)
	}

	// Look up metadata, then connect to run commands.
	handle, err := microsandbox.GetSandbox(ctx, name)
	if err != nil {
		t.Fatalf("GetSandbox after detach: %v", err)
	}
	sb2 := handle
	err = handle.EnsureRunning(ctx)
	if err != nil {
		t.Fatalf("Connect after GetSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb2.Stop(stopCtx)
		_ = sb2.Close()
		_ = microsandbox.RemoveSandbox(context.Background(), name)
	})

	out, err := sb2.Shell(ctx, "echo still-alive")
	if err != nil {
		t.Fatalf("Shell on reattached sandbox: %v", err)
	}
	if !strings.Contains(out.Stdout(), "still-alive") {
		t.Errorf("stdout %q does not contain 'still-alive'", out.Stdout())
	}
}

// ---------------------------------------------------------------------------
// Port publishing
// ---------------------------------------------------------------------------

// TestPortPublishing verifies that a port published on the host is actually
// reachable. We run a netcat listener on the guest and connect from the host.
func TestPortPublishing(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-ports-" + t.Name()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("select host port: %v", err)
	}
	hostPort := uint16(listener.Addr().(*net.TCPAddr).Port)
	// This discovers a free port, not a reservation across runtime startup.
	// Avoid sharing fixed port 17777 between independent CI jobs on one host.
	if err := listener.Close(); err != nil {
		t.Fatalf("release candidate host port: %v", err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("generate response identity: %v", err)
	}
	want := fmt.Sprintf("hello-port-%x", nonce)
	t.Logf("publishing 127.0.0.1:%d -> guest:7777, response %q", hostPort, want)

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithPorts(map[uint16]uint16{hostPort: 7777}),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with ports: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// Start a background listener on guest port 7777 and immediately send a
	// response, then connect from the host side to verify end-to-end.
	handle, err := sb.ShellStream(ctx, "printf '"+want+"' | nc -l -p 7777")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer handle.Close()

	// Give netcat time to bind.
	time.Sleep(500 * time.Millisecond)

	conn, err := dialWithRetry(fmt.Sprintf("127.0.0.1:%d", hostPort), 5, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("connect to published port: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, len(want))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read published-port response: %v", err)
	}
	if string(buf) != want {
		t.Errorf("got %q from published port, want %q", string(buf), want)
	}
}

// dialWithRetry attempts a TCP dial up to attempts times with the given delay
// between each attempt.
func dialWithRetry(addr string, attempts int, delay time.Duration) (net.Conn, error) {
	var (
		conn net.Conn
		err  error
	)
	for i := 0; i < attempts; i++ {
		conn, err = net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			return conn, nil
		}
		time.Sleep(delay)
	}
	return nil, err
}

// ---------------------------------------------------------------------------
// Network policy
// ---------------------------------------------------------------------------

// TestNetworkPolicyNone verifies that a sandbox with policy "none" cannot
// reach external hosts. The policy gates outbound connections, not DNS
// resolution (the guest's local resolver still answers), so we assert on
// an actual outbound connection attempt rather than a name lookup.
func TestNetworkPolicyNone(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-netpolicy-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(microsandbox.NetworkPolicy.None()),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with network none: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// TCP egress check (wget) rather than ICMP — see comment in
	// TestNetworkPolicyProfiles. Should fail under policy=none regardless.
	out, err := sb.Shell(ctx, "wget -q -O - --timeout=3 http://1.1.1.1/",
		microsandbox.WithExecTimeout(10*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if out.Success() {
		t.Errorf("expected wget to fail with policy=none, got stdout=%q stderr=%q",
			out.Stdout(), out.Stderr())
	}
}

// TestDisableNetworkRemovesDevice verifies that the guest has no network device
// or route, that this survives a restart, and that options which configure the
// network stack do not bring the device back. NetworkPolicy.None keeps the device.
func TestDisableNetworkRemovesDevice(t *testing.T) {
	ctx := integrationCtx(t)
	const probe = "ls -d /sys/class/net/*/device 2>/dev/null; tail -n +2 /proc/net/route"

	probeGuest := func(sb *microsandbox.Sandbox) string {
		t.Helper()
		out, err := sb.Shell(ctx, probe)
		if err != nil {
			t.Fatalf("Shell: %v", err)
		}
		return strings.TrimSpace(out.Stdout())
	}
	create := func(t *testing.T, name string, opts ...microsandbox.SandboxOption) *microsandbox.Sandbox {
		t.Helper()
		sb, err := createSandbox(t, ctx, name, append(opts, microsandbox.WithImage(goIntegrationImage))...)
		if err != nil {
			t.Fatalf("CreateSandbox %s: %v", name, err)
		}
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = sb.Stop(stopCtx)
			_ = sb.Close()
		})
		return sb
	}

	denied := create(t, "go-sdk-net-denied", microsandbox.WithNetwork(microsandbox.NetworkPolicy.None()))
	if got := probeGuest(denied); got == "" {
		t.Fatal("probe found no device with NetworkPolicy.None; it cannot detect one")
	}

	for name, opts := range map[string][]microsandbox.SandboxOption{
		"alone": nil,
		"with-secret-and-proxy": {
			microsandbox.WithSecrets(microsandbox.Secret.Env("API_KEY", "value", microsandbox.SecretEnvOptions{
				Allow: []string{"api.example.com"},
			})),
			microsandbox.WithSecretDefaults(microsandbox.SecretDefaults{
				AllowPlaceholdersFor: []string{"api.example.com"},
				ViolationAction:      microsandbox.ViolationActionBlock,
			}),
			microsandbox.WithProxy(microsandbox.SOCKS5Proxy("127.0.0.1:1080")),
		},
	} {
		t.Run(name, func(t *testing.T) {
			name := "go-sdk-net-disabled-" + name
			disabled := create(t, name, append(opts, microsandbox.WithDisableNetwork())...)
			if got := probeGuest(disabled); got != "" {
				t.Fatalf("network device or route present after create: %q", got)
			}

			if err := disabled.Stop(ctx); err != nil {
				t.Fatalf("Stop: %v", err)
			}
			restarted, err := microsandbox.StartSandbox(ctx, name)
			if err != nil {
				t.Fatalf("StartSandbox: %v", err)
			}
			t.Cleanup(func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_ = restarted.Stop(stopCtx)
				_ = restarted.Close()
			})
			if got := probeGuest(restarted); got != "" {
				t.Fatalf("network device or route present after restart: %q", got)
			}
		})
	}
}

// TestNetworkPolicyAllowAll verifies that allow-all policy lets the sandbox
// reach the network. Uses wget over TCP rather than ping to avoid
// CI-environment ICMP restrictions.
func TestNetworkPolicyAllowAll(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-netallow-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(microsandbox.NetworkPolicy.AllowAll()),
	)
	if err != nil {
		t.Fatalf("CreateSandbox allow-all: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "wget -q -O - --timeout=10 http://1.1.1.1/",
		microsandbox.WithExecTimeout(20*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !out.Success() {
		t.Errorf("wget failed with allow-all policy: stdout=%q stderr=%q",
			out.Stdout(), out.Stderr())
	}
}

// ---------------------------------------------------------------------------
// DNS filtering
// ---------------------------------------------------------------------------

// TestDNSBlockDomain verifies that a blocked domain cannot be resolved.
func TestDNSBlockDomain(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-dns-" + t.Name()
	network := microsandbox.NetworkPolicy.AllowAll()
	network.DenyDomains = []string{"blocked-domain-test.example.com"}

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with block_domains: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "nslookup blocked-domain-test.example.com; true",
		microsandbox.WithExecTimeout(10*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	combined := out.Stdout() + out.Stderr()
	if out.Success() && !strings.Contains(combined, "NXDOMAIN") &&
		!strings.Contains(combined, "SERVFAIL") &&
		!strings.Contains(combined, "REFUSED") &&
		!strings.Contains(combined, "can't resolve") {
		t.Errorf("expected DNS block, got stdout=%q stderr=%q", out.Stdout(), out.Stderr())
	}
}

// TestDNSBlockDomainSuffix verifies that a blocked suffix prevents resolution
// of any domain under that suffix.
func TestDNSBlockDomainSuffix(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-dnssuffix-" + t.Name()
	network := microsandbox.NetworkPolicy.AllowAll()
	network.DenyDomainSuffixes = []string{".blocked-suffix-test.invalid"}

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithNetwork(network),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with block_domain_suffixes: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "nslookup anything.blocked-suffix-test.invalid; true",
		microsandbox.WithExecTimeout(10*time.Second))
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	combined := out.Stdout() + out.Stderr()
	if out.Success() && !strings.Contains(combined, "NXDOMAIN") &&
		!strings.Contains(combined, "SERVFAIL") &&
		!strings.Contains(combined, "REFUSED") &&
		!strings.Contains(combined, "can't resolve") {
		t.Errorf("expected DNS block for suffix, got stdout=%q stderr=%q",
			out.Stdout(), out.Stderr())
	}
}

// ---------------------------------------------------------------------------
// Rootfs patches
// ---------------------------------------------------------------------------

// TestPatchText verifies that a text patch creates a file with the expected
// content before the VM boots.
func TestPatchText(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-patch-text-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithPatches(
			microsandbox.Patch.Text("/etc/go-sdk-test.conf", "hello-from-patch\n", microsandbox.PatchOptions{}),
		),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with patch: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "cat /etc/go-sdk-test.conf")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), "hello-from-patch") {
		t.Errorf("patched file content: got %q", out.Stdout())
	}
}

// TestPatchMkdir verifies that a mkdir patch creates a directory.
func TestPatchMkdir(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-patch-mkdir-" + t.Name()

	mode := uint32(0o755)
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithPatches(
			microsandbox.Patch.Mkdir("/opt/go-sdk-dir", microsandbox.PatchOptions{Mode: &mode}),
		),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with mkdir patch: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "test -d /opt/go-sdk-dir && echo dir-exists")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), "dir-exists") {
		t.Errorf("expected directory to exist, stdout=%q", out.Stdout())
	}
}

// TestPatchAppend verifies that an append patch adds content to an existing
// file. We target /etc/profile because agentd rewrites /etc/hosts and
// /etc/hostname at boot, which would erase a patch applied to those files.
func TestPatchAppend(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-patch-append-" + t.Name()

	const marker = "go-sdk-append-marker"
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithPatches(
			microsandbox.Patch.Append("/etc/profile", "\n# "+marker+"\n"),
		),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with append patch: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "cat /etc/profile")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), marker) {
		t.Errorf("expected appended marker in /etc/profile, stdout=%q", out.Stdout())
	}
}

// TestPatchSymlink verifies that a symlink patch creates a working symlink.
func TestPatchSymlink(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-patch-symlink-" + t.Name()

	// /etc, not /tmp: alpine's default sandbox config mounts a fresh
	// tmpfs over /tmp at boot, which wipes anything patches put there.
	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithPatches(
			microsandbox.Patch.Text("/etc/original.txt", "original\n", microsandbox.PatchOptions{}),
			microsandbox.Patch.Symlink("/etc/original.txt", "/etc/link.txt", microsandbox.PatchOptions{}),
		),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with symlink patch: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	out, err := sb.Shell(ctx, "cat /etc/link.txt")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), "original") {
		t.Errorf("symlink did not resolve: stdout=%q", out.Stdout())
	}
}

// ---------------------------------------------------------------------------
// Streaming exec
// ---------------------------------------------------------------------------

// TestExecStreamCollect starts a streaming exec session and collects all events
// into stdout/stderr, verifying the exit code and content.
func TestExecStreamCollect(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	handle, err := sb.ShellStream(ctx, "echo stream-out; echo stream-err >&2; exit 7")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer handle.Close()

	var stdout, stderr strings.Builder
	var exitCode int
	for {
		ev, err := handle.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		switch ev.Kind {
		case microsandbox.ExecEventStdout:
			stdout.Write(ev.Data)
		case microsandbox.ExecEventStderr:
			stderr.Write(ev.Data)
		case microsandbox.ExecEventExited:
			exitCode = ev.ExitCode
		case microsandbox.ExecEventDone:
			goto done
		}
	}
done:
	if !strings.Contains(stdout.String(), "stream-out") {
		t.Errorf("stdout %q missing 'stream-out'", stdout.String())
	}
	if !strings.Contains(stderr.String(), "stream-err") {
		t.Errorf("stderr %q missing 'stream-err'", stderr.String())
	}
	if exitCode != 7 {
		t.Errorf("exit code: got %d, want 7", exitCode)
	}
}

// TestExecStreamStartedEvent verifies the Started event carries a non-zero PID.
func TestExecStreamStartedEvent(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	handle, err := sb.ExecStream(ctx, "echo", []string{"hi"})
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	defer handle.Close()

	var gotStarted bool
	for {
		ev, err := handle.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventStarted {
			if ev.PID == 0 {
				t.Error("Started event: PID should be non-zero")
			}
			gotStarted = true
		}
		if ev.Kind == microsandbox.ExecEventDone {
			break
		}
	}
	if !gotStarted {
		t.Error("never received ExecEventStarted")
	}
}

// TestExecStreamSignal verifies that sending SIGTERM to a running process
// causes it to exit and the stream to end.
func TestExecStreamSignal(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	handle, err := sb.ShellStream(ctx, "sleep 60")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer handle.Close()

	// Wait for the Started event so the process is actually running.
	for {
		ev, err := handle.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv (waiting for start): %v", err)
		}
		if ev.Kind == microsandbox.ExecEventStarted {
			break
		}
	}

	// Send SIGTERM (15).
	if err := handle.Signal(ctx, 15); err != nil {
		t.Fatalf("Signal: %v", err)
	}

	// Drain until done; expect an Exited event.
	deadline := time.After(10 * time.Second)
	var gotExited bool
	for {
		select {
		case <-deadline:
			t.Fatal("stream did not end within 10s after SIGTERM")
		default:
		}
		ev, err := handle.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv after signal: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventExited {
			gotExited = true
		}
		if ev.Kind == microsandbox.ExecEventDone {
			break
		}
	}
	if !gotExited {
		t.Error("never received ExecEventExited after SIGTERM")
	}
}

// TestExecStreamCtxCancel verifies that cancelling the ctx on Recv returns
// ctx.Err() promptly.
func TestExecStreamCtxCancel(t *testing.T) {
	sb := sharedTestSandbox(t)
	outerCtx := integrationCtx(t)

	handle, err := sb.ShellStream(outerCtx, "sleep 60")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer func() {
		_ = handle.Kill(outerCtx)
		_ = handle.Close()
	}()

	// Wait for Started so the process is alive.
	for {
		ev, err := handle.Recv(outerCtx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventStarted {
			break
		}
	}

	recvCtx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := handle.Recv(recvCtx)
		errc <- err
	}()

	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected error after ctx cancel")
		}
		if !strings.Contains(err.Error(), "context canceled") {
			t.Errorf("expected context canceled, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Recv did not return after ctx cancel within 5s")
	}
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

// TestSecretPlaceholderSubstitution verifies that a secret value never appears
// in the sandbox environment and that the placeholder is visible inside.
func TestSecretPlaceholderSubstitution(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-secret-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithSecrets(microsandbox.Secret.Env(
			"MY_API_KEY",
			"super-secret-value-xyz",
			microsandbox.SecretEnvOptions{
				Allow:       []string{"api.example.com"},
				Placeholder: "$MY_API_KEY_PLACEHOLDER",
			},
		)),
	)
	if err != nil {
		t.Fatalf("CreateSandbox with secret: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	// The actual secret value must not appear inside the sandbox.
	out, err := sb.Shell(ctx, "printenv MY_API_KEY; true")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if strings.Contains(out.Stdout(), "super-secret-value-xyz") {
		t.Error("secret value leaked into sandbox environment")
	}
	// The placeholder should be visible instead.
	if !strings.Contains(out.Stdout(), "$MY_API_KEY_PLACEHOLDER") {
		t.Errorf("placeholder not visible in sandbox env, got %q", out.Stdout())
	}
}

// ---------------------------------------------------------------------------
// TestListSandboxesWithLabels
// ---------------------------------------------------------------------------

// TestListSandboxesWithLabels verifies that ListSandboxesWith narrows results
// by labels, AND-matching multiple selectors.
func TestListSandboxesWithLabels(t *testing.T) {
	ctx := integrationCtx(t)
	owner := "go-sdk-owner-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	mineWeb := owner + "-web"
	mineJob := owner + "-job"
	other := owner + "-other"

	create := func(name string, labels map[string]string) {
		sb, err := createSandbox(t, ctx, name,
			microsandbox.WithImage(goIntegrationImage),
			microsandbox.WithLabels(labels),
		)
		if err != nil {
			t.Fatalf("CreateSandbox %s: %v", name, err)
		}
		t.Cleanup(func() {
			c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = sb.Stop(c)
			_ = sb.Close()
			_ = microsandbox.RemoveSandbox(c, name)
		})
	}

	create(mineWeb, map[string]string{"owner": owner, "tier": "web"})
	create(mineJob, map[string]string{"owner": owner, "tier": "job"})
	create(other, map[string]string{"owner": owner + "-someone-else"})

	names := func(labels map[string]string) map[string]bool {
		page, err := microsandbox.ListSandboxesWith(ctx, microsandbox.WithListLabels(labels))
		if err != nil {
			t.Fatalf("ListSandboxesWith: %v", err)
		}
		set := make(map[string]bool, len(page.Sandboxes))
		for _, h := range page.Sandboxes {
			set[h.Name()] = true
		}
		return set
	}

	// Single selector → both of mine, not the other owner's.
	byOwner := names(map[string]string{"owner": owner})
	if !byOwner[mineWeb] || !byOwner[mineJob] {
		t.Errorf("owner filter missing own sandboxes: %v", byOwner)
	}
	if byOwner[other] {
		t.Errorf("owner filter leaked another owner's sandbox: %v", byOwner)
	}

	// AND of two selectors → only the web one.
	byOwnerWeb := names(map[string]string{"owner": owner, "tier": "web"})
	if !byOwnerWeb[mineWeb] {
		t.Errorf("owner+tier filter missing the web sandbox: %v", byOwnerWeb)
	}
	if byOwnerWeb[mineJob] || byOwnerWeb[other] {
		t.Errorf("owner+tier filter matched too broadly: %v", byOwnerWeb)
	}
}

// TestMetricsSamplingOptionsPersist verifies both sampling controls survive a
// create round-trip into the persisted configuration inspection.
func TestMetricsSamplingOptionsPersist(t *testing.T) {
	ctx := integrationCtx(t)

	t.Run("interval", func(t *testing.T) {
		name := "go-sdk-metrics-interval-" + strings.ReplaceAll(t.Name(), "/", "-")
		sb, err := createSandbox(t, ctx, name,
			microsandbox.WithImage(goIntegrationImage),
			microsandbox.WithMetricsSampleInterval(2*time.Second),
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
		})

		cfg := liveConfigJSON(t, ctx, sb)
		if !strings.Contains(cfg, `"metrics_sample_interval_ms":2000`) {
			t.Errorf("expected metrics_sample_interval_ms:2000, got: %s", cfg)
		}
	})

	t.Run("disable", func(t *testing.T) {
		name := "go-sdk-metrics-disable-" + strings.ReplaceAll(t.Name(), "/", "-")
		sb, err := createSandbox(t, ctx, name,
			microsandbox.WithImage(goIntegrationImage),
			microsandbox.WithDisableMetricsSample(),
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
		})

		cfg := liveConfigJSON(t, ctx, sb)
		if !strings.Contains(cfg, `"disable_metrics_sample":true`) {
			t.Errorf("expected disable_metrics_sample:true, got: %s", cfg)
		}
	})
}

func TestSandboxRlimitsReachGuestAndInspection(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-sandbox-rlimit-" + strings.ReplaceAll(t.Name(), "/", "-")

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithSandboxRlimits(
			microsandbox.Rlimit{Resource: microsandbox.RlimitCore, Soft: 0, Hard: 0},
			microsandbox.Rlimit{Resource: microsandbox.RlimitNofile, Soft: 4096, Hard: 4096},
		),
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

	out, err := sb.Exec(ctx, "sh", []string{"-c", "ulimit -c"})
	if err != nil {
		t.Fatalf("Exec ulimit -c: %v", err)
	}
	if strings.TrimSpace(out.Stdout()) != "0" {
		t.Fatalf("ulimit -c = %q, want 0", strings.TrimSpace(out.Stdout()))
	}

	config, err := sb.Config(ctx)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	limits, err := config.Spec.RlimitValues()
	if err != nil {
		t.Fatalf("RlimitValues: %v", err)
	}
	if len(limits) != 2 {
		t.Fatalf("persisted rlimits = %#v, want 2", limits)
	}

	override, err := sb.Exec(ctx, "sh", []string{"-c", "ulimit -n"},
		microsandbox.WithExecRlimits(microsandbox.Rlimit{
			Resource: microsandbox.RlimitNofile, Soft: 1024, Hard: 1024,
		}))
	if err != nil {
		t.Fatalf("Exec override: %v", err)
	}
	if strings.TrimSpace(override.Stdout()) != "1024" {
		t.Fatalf("override ulimit -n = %q, want 1024", strings.TrimSpace(override.Stdout()))
	}
}

func TestSandboxRlimitsProgressAndReplace(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-sandbox-rlimit-progress-" + strings.ReplaceAll(t.Name(), "/", "-")
	limits := microsandbox.WithSandboxRlimits(
		microsandbox.Rlimit{Resource: microsandbox.RlimitCore, Soft: 0, Hard: 0},
	)

	events, results := microsandbox.CreateSandboxWithProgress(ctx, name,
		microsandbox.WithImage(goIntegrationImage), limits)
	for range events {
	}
	result := <-results
	if result.Err != nil {
		t.Fatalf("CreateSandboxWithProgress: %v", result.Err)
	}
	sb := result.Sandbox
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	config, err := sb.Config(ctx)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	persistedLimits, err := config.Spec.RlimitValues()
	if err != nil {
		t.Fatalf("RlimitValues: %v", err)
	}
	if len(persistedLimits) != 1 || persistedLimits[0].Resource != microsandbox.RlimitCore ||
		persistedLimits[0].Soft != 0 || persistedLimits[0].Hard != 0 {
		t.Fatalf("progress-created limits = %#v, want core 0/0", persistedLimits)
	}

	replacement, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithReplace(),
		microsandbox.WithSandboxRlimits(
			microsandbox.Rlimit{Resource: microsandbox.RlimitNofile, Soft: 4096, Hard: 4096},
		),
	)
	if err != nil {
		t.Fatalf("replace CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = replacement.Stop(stopCtx)
		_ = replacement.Close()
	})

	replacementConfig, err := replacement.Config(ctx)
	if err != nil {
		t.Fatalf("replacement Config: %v", err)
	}
	replacementLimits, err := replacementConfig.Spec.RlimitValues()
	if err != nil {
		t.Fatalf("replacement RlimitValues: %v", err)
	}
	if len(replacementLimits) != 1 || replacementLimits[0].Resource != microsandbox.RlimitNofile {
		t.Fatalf("replacement limits = %#v", replacementLimits)
	}
}

func TestSandboxesCreateWithProgressRlimits(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-sandbox-rlimit-retained-progress-" + strings.ReplaceAll(t.Name(), "/", "-")
	selected, err := microsandbox.ConfiguredContext()
	if err != nil {
		t.Fatalf("ConfiguredContext: %v", err)
	}

	events, results := selected.Sandboxes().CreateWithProgress(ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithSandboxRlimits(
			microsandbox.Rlimit{Resource: microsandbox.RlimitCore, Soft: 0, Hard: 0},
		))
	for range events {
	}
	result := <-results
	if result.Err != nil {
		t.Fatalf("Sandboxes.CreateWithProgress: %v", result.Err)
	}
	sb := result.Sandbox
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Stop(stopCtx)
		_ = sb.Close()
	})

	config, err := sb.Config(ctx)
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	limits, err := config.Spec.RlimitValues()
	if err != nil {
		t.Fatalf("RlimitValues: %v", err)
	}
	if len(limits) != 1 || limits[0].Resource != microsandbox.RlimitCore ||
		limits[0].Soft != 0 || limits[0].Hard != 0 {
		t.Fatalf("retained progress limits = %#v, want core 0/0", limits)
	}

	out, err := sb.Exec(ctx, "sh", []string{"-c", "ulimit -c"})
	if err != nil {
		t.Fatalf("Exec ulimit -c: %v", err)
	}
	if strings.TrimSpace(out.Stdout()) != "0" {
		t.Fatalf("ulimit -c = %q, want 0", strings.TrimSpace(out.Stdout()))
	}
}

func TestSandboxRlimitsConnectOrCreateRejected(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-sandbox-rlimit-connect-" + strings.ReplaceAll(t.Name(), "/", "-")
	limits := microsandbox.WithSandboxRlimits(
		microsandbox.Rlimit{Resource: microsandbox.RlimitCore, Soft: 0, Hard: 0},
	)
	selected, err := microsandbox.ConfiguredContext()
	if err != nil {
		t.Fatalf("ConfiguredContext: %v", err)
	}

	connect := map[string]func(context.Context, string, ...microsandbox.SandboxOption) (*microsandbox.Sandbox, error){
		"package": microsandbox.ConnectOrCreateSandbox,
		"retained": func(ctx context.Context, name string, options ...microsandbox.SandboxOption) (*microsandbox.Sandbox, error) {
			return selected.Sandboxes().ConnectOrCreate(ctx, name, options...)
		},
	}
	for entryName, entry := range connect {
		t.Run(entryName+"/absent", func(t *testing.T) {
			_, err := entry(ctx, name, microsandbox.WithImage(goIntegrationImage), limits)
			if !microsandbox.IsKind(err, microsandbox.ErrInvalidConfig) {
				t.Fatalf("absent ConnectOrCreate err = %v, want ErrInvalidConfig", err)
			}
		})
		t.Run(entryName+"/concurrent", func(t *testing.T) {
			errs := make(chan error, 2)
			for range 2 {
				go func() {
					_, err := entry(ctx, name, microsandbox.WithImage(goIntegrationImage), limits)
					errs <- err
				}()
			}
			for range 2 {
				if err := <-errs; !microsandbox.IsKind(err, microsandbox.ErrInvalidConfig) {
					t.Fatalf("concurrent ConnectOrCreate err = %v, want ErrInvalidConfig", err)
				}
			}
		})
	}

	existing, err := createSandbox(t, ctx, name, microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = existing.Stop(stopCtx)
		_ = existing.Close()
	})

	for entryName, entry := range connect {
		t.Run(entryName+"/present", func(t *testing.T) {
			if _, err := entry(ctx, name, microsandbox.WithImage(goIntegrationImage), limits); !microsandbox.IsKind(err, microsandbox.ErrInvalidConfig) {
				t.Fatalf("present ConnectOrCreate err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestSandboxRlimitsRejectDuplicateResources(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-sandbox-rlimit-duplicate-" + strings.ReplaceAll(t.Name(), "/", "-")

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithSandboxRlimits(
			microsandbox.Rlimit{Resource: microsandbox.RlimitNofile, Soft: 4096, Hard: 4096},
			microsandbox.Rlimit{Resource: microsandbox.RlimitNofile, Soft: 2048, Hard: 2048},
		),
	)
	if err == nil {
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = sb.Stop(stopCtx)
			_ = sb.Close()
		})
		t.Fatal("duplicate sandbox rlimits unexpectedly created a sandbox")
	}

	if handle, getErr := microsandbox.GetSandbox(ctx, name); getErr == nil {
		status, statusErr := handle.Status(ctx)
		_ = handle.Close()
		if statusErr == nil && status == microsandbox.SandboxStatusRunning {
			t.Fatal("duplicate rlimit failure left a running sandbox")
		}
	}
}
