//go:build integration && microsandbox_ffi_path

package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestExecHandleTakeStdinReturnsNilWhenNotPiped verifies the contract added
// in this change set: TakeStdin must return nil when the session was not
// started with WithExecStdinPipe.
func TestExecHandleTakeStdinReturnsNilWhenNotPiped(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ExecStream(ctx, "echo", []string{"hi"})
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	defer h.Close()

	if sink := h.TakeStdin(); sink != nil {
		t.Errorf("TakeStdin without WithExecStdinPipe: got %v, want nil", sink)
	}
}

// TestExecHandleTakeStdinSingleTake verifies that subsequent TakeStdin
// calls return nil after the first one (single-take semantics).
func TestExecHandleTakeStdinSingleTake(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "cat", microsandbox.WithExecStdinPipe())
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	first := h.TakeStdin()
	if first == nil {
		t.Fatal("first TakeStdin: got nil with stdin pipe enabled")
	}
	defer first.Close()
	second := h.TakeStdin()
	if second != nil {
		t.Errorf("second TakeStdin: got %v, want nil", second)
	}
}

// TestExecHandleStdinPipeRoundtrip writes data to a long-running cat
// process, closes stdin, and verifies the bytes echo back via stdout.
func TestExecHandleStdinPipeRoundtrip(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "cat", microsandbox.WithExecStdinPipe())
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	sink := h.TakeStdin()
	if sink == nil {
		t.Fatal("TakeStdin: got nil with stdin pipe enabled")
	}

	const payload = "hello-via-stdin\n"
	if _, err := sink.Write([]byte(payload)); err != nil {
		t.Fatalf("stdin Write: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("stdin Close: %v", err)
	}

	var stdout strings.Builder
	deadline := time.After(15 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("did not receive stdout within 15s; got %q", stdout.String())
		default:
		}
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		switch ev.Kind {
		case microsandbox.ExecEventStdout:
			stdout.Write(ev.Data)
		case microsandbox.ExecEventDone:
			goto done
		}
	}
done:
	if !strings.Contains(stdout.String(), "hello-via-stdin") {
		t.Errorf("stdin echo: got %q want it to contain payload", stdout.String())
	}
}

// TestExecSinkEmptyWriteKeepsStdinOpen verifies that a zero-length Write is a
// no-op, as io.Writer callers expect, and that only Close sends EOF.
func TestExecSinkEmptyWriteKeepsStdinOpen(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "cat", microsandbox.WithExecStdinPipe())
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	sink := h.TakeStdin()
	if sink == nil {
		t.Fatal("TakeStdin: got nil with stdin pipe enabled")
	}

	for _, p := range []string{"aaaaa", "", "bbbbb"} {
		if n, err := sink.Write([]byte(p)); n != len(p) || err != nil {
			t.Fatalf("stdin Write(%q) = (%d, %v), want (%d, nil)", p, n, err, len(p))
		}
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("stdin Close: %v", err)
	}
	if _, err := sink.Write([]byte("after EOF")); err == nil {
		t.Fatal("Write after Close: got nil error")
	}

	out, err := h.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got := out.Stdout(); got != "aaaaabbbbb" {
		t.Errorf("stdout: got %q want %q", got, "aaaaabbbbb")
	}
}

// TestExecHandleTTYResize verifies that TTY allocation and resize remain
// usable while another goroutine is blocked receiving process output.
func TestExecHandleTTYResize(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(
		ctx,
		"test -t 0 && test -t 1 || exit 42; printf 'ready\\n'; read value; stty size; printf 'stderr-marker\\n' >&2",
		microsandbox.WithExecStdinPipe(),
		microsandbox.WithExecTTY(true),
	)
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	sink := h.TakeStdin()
	if sink == nil {
		t.Fatal("TakeStdin: got nil with stdin pipe enabled")
	}

	var stdout strings.Builder
	var stderr strings.Builder
	recv := func(stage string) *microsandbox.ExecEvent {
		t.Helper()
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv %s: %v", stage, err)
		}
		if ev.Kind == microsandbox.ExecEventStdout {
			stdout.Write(ev.Data)
		}
		if ev.Kind == microsandbox.ExecEventStderr {
			stderr.Write(ev.Data)
		}
		if ev.Kind == microsandbox.ExecEventFailed {
			t.Fatalf("exec failed during %s: %#v", stage, ev.Failure)
		}
		if ev.Kind == microsandbox.ExecEventExited || ev.Kind == microsandbox.ExecEventDone {
			t.Fatalf("exec ended during %s: stdout=%q stderr=%q", stage, stdout.String(), stderr.String())
		}
		return ev
	}

	for !strings.Contains(stdout.String(), "ready") {
		recv("TTY readiness")
	}

	recvStarted := make(chan struct{})
	type recvResult struct {
		event *microsandbox.ExecEvent
		err   error
	}
	recvDone := make(chan recvResult, 1)
	go func() {
		close(recvStarted)
		event, err := h.Recv(ctx)
		recvDone <- recvResult{event: event, err: err}
	}()
	<-recvStarted
	// The command emits no more output until stdin arrives, so Recv remains
	// blocked here. This exercises control delivery independently of the event
	// receiver lock rather than merely resizing between Recv calls.
	time.Sleep(100 * time.Millisecond)

	resizeDone := make(chan error, 1)
	go func() { resizeDone <- h.Resize(ctx, 40, 100) }()
	select {
	case err := <-resizeDone:
		if err != nil {
			t.Fatalf("Resize: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resize blocked behind Recv")
	}

	if _, err := sink.Write([]byte("continue\n")); err != nil {
		t.Fatalf("stdin Write: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("stdin Close: %v", err)
	}

	select {
	case result := <-recvDone:
		if result.err != nil {
			t.Fatalf("concurrent Recv: %v", result.err)
		}
		if result.event.Kind == microsandbox.ExecEventStdout {
			stdout.Write(result.event.Data)
		}
		if result.event.Kind == microsandbox.ExecEventStderr {
			stderr.Write(result.event.Data)
		}
		if result.event.Kind == microsandbox.ExecEventFailed {
			t.Fatalf("concurrent exec failed: %#v", result.event.Failure)
		}
		if result.event.Kind == microsandbox.ExecEventExited && result.event.ExitCode != 0 {
			t.Fatalf("concurrent exec exited with code %d", result.event.ExitCode)
		}
		if result.event.Kind == microsandbox.ExecEventDone {
			t.Fatalf("exec ended before resized output: stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent Recv did not complete")
	}

	for !strings.Contains(stdout.String(), "40 100") || !strings.Contains(stdout.String(), "stderr-marker") {
		recv("resized TTY output")
	}
	if stderr.Len() != 0 {
		t.Fatalf("TTY stderr should be merged into stdout, got stderr=%q", stderr.String())
	}
}

// TestExecHandleWaitReturnsExitCode verifies Wait blocks until the process
// exits and returns the right code.
func TestExecHandleWaitReturnsExitCode(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "exit 13")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	code, err := h.Wait(ctx)
	if err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if code != 13 {
		t.Errorf("Wait: got %d, want 13", code)
	}
}

// TestExecHandleKill sends SIGKILL to a running process via the dedicated
// helper and verifies the stream ends.
func TestExecHandleKill(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "sleep 60")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	// Wait for the process to actually be running.
	for {
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventStarted {
			break
		}
	}
	if err := h.Kill(ctx); err != nil {
		t.Fatalf("Kill: %v", err)
	}

	deadline := time.After(10 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("stream did not end within 10s after Kill")
		default:
		}
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv after Kill: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventDone {
			return
		}
	}
}

// TestExecHandleID verifies that ID returns a non-empty correlation token
// for the exec session.
func TestExecHandleID(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "echo go-sdk-id-test")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	id, err := h.ID()
	if err != nil {
		t.Fatalf("ID: %v", err)
	}
	if id == "" {
		t.Error("ID: empty")
	}
}

// TestExecStreamFailedEventOnMissingBinary verifies that running a binary
// that doesn't exist surfaces an ExecEventFailed (not Started + Exited).
//
// Some runtime versions deliver ExecEventFailed; others map the missing
// binary to a non-zero Exited from the shell wrapper. Both are acceptable;
// we only assert that we either see a Failed event or no Started event,
// matching how the Node SDK validates this surface.
func TestExecStreamFailedEventOnMissingBinary(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ExecStream(ctx, "/no/such/binary-go-sdk", nil)
	if err != nil {
		// Some runtimes reject the start synchronously; that's also fine.
		t.Logf("ExecStream synchronous error (acceptable): %v", err)
		return
	}
	defer h.Close()

	var sawStarted, sawFailed bool
	deadline := time.After(15 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("stream did not end within 15s for missing-binary exec")
		default:
		}
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		switch ev.Kind {
		case microsandbox.ExecEventStarted:
			sawStarted = true
		case microsandbox.ExecEventFailed:
			sawFailed = true
			if ev.Failure == nil {
				t.Error("Failed event with nil Failure")
			} else if ev.Failure.Message == "" {
				t.Error("Failed.Message: empty")
			}
		case microsandbox.ExecEventDone:
			goto done
		}
	}
done:
	if sawStarted && !sawFailed {
		t.Error("missing binary should not produce Started without a Failed afterwards")
	}
}

// TestExecWithExecUserOverride verifies that WithExecUser overrides the
// per-command user (independent of the sandbox-level WithUser).
func TestExecWithExecUserOverride(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Exec(ctx, "whoami", nil, microsandbox.WithExecUser("nobody"))
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !strings.Contains(out.Stdout(), "nobody") {
		t.Errorf("whoami: got %q want it to contain 'nobody'", out.Stdout())
	}
}

// TestExecWithExecEnvOverlay verifies WithExecEnv overlays the
// sandbox-level env.
func TestExecWithExecEnvOverlay(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-execenv-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithEnv(map[string]string{"BASE_VAR": "from-sandbox"}),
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

	out, err := sb.Shell(ctx, "echo $BASE_VAR:$EXEC_VAR",
		microsandbox.WithExecEnv(map[string]string{"EXEC_VAR": "from-exec"}),
	)
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if !strings.Contains(out.Stdout(), "from-sandbox:from-exec") {
		t.Errorf("env overlay: got %q", out.Stdout())
	}
}

// TestExecOutputBytesAccessor verifies that StdoutBytes/StderrBytes return
// raw byte slices alongside the string view.
func TestExecOutputBytesAccessor(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Shell(ctx, "printf 'A\\x00B'")
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	b := out.StdoutBytes()
	if len(b) != 3 || b[0] != 'A' || b[1] != 0 || b[2] != 'B' {
		t.Errorf("StdoutBytes: got %v want [65 0 66]", b)
	}
}

// TestShellStream verifies that ShellStream wraps /bin/sh -c and emits
// stream events end-to-end.
func TestShellStream(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ShellStream(ctx, "for i in 1 2 3; do echo line-$i; done")
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer h.Close()

	var stdout strings.Builder
	for {
		ev, err := h.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if ev.Kind == microsandbox.ExecEventStdout {
			stdout.Write(ev.Data)
		}
		if ev.Kind == microsandbox.ExecEventDone {
			break
		}
	}
	for i := 1; i <= 3; i++ {
		want := "line-" + string(rune('0'+i))
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("missing %q in stream stdout: %q", want, stdout.String())
		}
	}
}

// Output exceeds the legacy 1 MiB JSON buffer. Neither direct execution nor
// collection may rerun the command to retrieve a result that already completed.
func TestCollectedLargeOutputAndRepeatableCompletion(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	const size = 2 * 1024 * 1024
	marker := fmt.Sprintf("/tmp/large-output-runs-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = sb.Shell(cleanCtx, "rm -f "+marker)
	})
	command := fmt.Sprintf("echo x >> %s; head -c 2097152 /dev/zero; head -c 2097152 /dev/zero >&2; exit 7", marker)
	output, err := sb.Shell(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.Stdout()) != size || len(output.Stderr()) != size || output.ExitCode() != 7 {
		t.Fatalf("direct output: %d/%d exit=%d", len(output.Stdout()), len(output.Stderr()), output.ExitCode())
	}
	execution, err := sb.ShellStream(ctx, command)
	if err != nil {
		t.Fatal(err)
	}
	defer execution.Close()
	collected, err := execution.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(collected.Stdout()) != size || len(collected.Stderr()) != size || collected.ExitCode() != 7 {
		t.Fatalf("collected output: %d/%d exit=%d", len(collected.Stdout()), len(collected.Stderr()), collected.ExitCode())
	}
	for range 2 {
		status, err := execution.Wait(ctx)
		if err != nil || status != 7 {
			t.Fatalf("retained completion: %d, %v", status, err)
		}
	}
	count, err := sb.Shell(ctx, "wc -l < "+marker)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(count.Stdout()) != "2" {
		t.Fatalf("execution replayed: %q", count.Stdout())
	}
}

// TestExecStdinBytes verifies that collected execution accepts fixed stdin
// bytes and closes stdin after writing them.
func TestExecStdinBytes(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	out, err := sb.Exec(ctx, "cat", nil, microsandbox.WithExecStdinBytes([]byte("hello")))
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if got := out.Stdout(); got != "hello" {
		t.Fatalf("stdout = %q, want %q", got, "hello")
	}
}

// TestExecStreamStdinBytes verifies that streaming execution accepts fixed
// stdin bytes and closes stdin after writing them.
func TestExecStreamStdinBytes(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	h, err := sb.ExecStream(ctx, "cat", nil, microsandbox.WithExecStdinBytes([]byte("hello")))
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	defer h.Close()

	out, err := h.Collect(ctx)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got := out.Stdout(); got != "hello" {
		t.Fatalf("stdout = %q, want %q", got, "hello")
	}
}

// TestAttachRlimits verifies that an attached session applies typed resource
// limits to the guest process.
func TestAttachRlimits(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	// Attach drives a local PTY; it needs a controlling terminal that a plain
	// `go test` process does not have. Opt in from an interactive shell.
	if os.Getenv("MSB_TEST_ATTACH_TTY") != "1" {
		t.Skip("attach requires a controlling terminal; set MSB_TEST_ATTACH_TTY=1")
	}

	code, err := sb.AttachWith(ctx, "sh", []string{"-c", "ulimit -n > /tmp/msb-rlimit"},
		microsandbox.WithAttachRlimits(microsandbox.Rlimit{
			Resource: microsandbox.RlimitNofile,
			Soft:     128,
			Hard:     128,
		}))
	if err != nil {
		t.Fatalf("AttachWith: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}

	got, err := sb.FS().ReadString(ctx, "/tmp/msb-rlimit")
	if err != nil {
		t.Fatalf("ReadString: %v", err)
	}
	if strings.TrimSpace(got) != "128" {
		t.Fatalf("ulimit -n = %q, want 128", strings.TrimSpace(got))
	}
}

// TestExecRlimitEntryPoints verifies that per-exec limits reach the guest on
// the collected, streaming, and shell entry points.
func TestExecRlimitEntryPoints(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	limits := microsandbox.WithExecRlimits(microsandbox.Rlimit{
		Resource: microsandbox.RlimitNofile, Soft: 128, Hard: 128,
	})

	out, err := sb.Exec(ctx, "sh", []string{"-c", "ulimit -n"}, limits)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if strings.TrimSpace(out.Stdout()) != "128" {
		t.Fatalf("Exec ulimit -n = %q, want 128", strings.TrimSpace(out.Stdout()))
	}

	shellOut, err := sb.Shell(ctx, "ulimit -n", limits)
	if err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if strings.TrimSpace(shellOut.Stdout()) != "128" {
		t.Fatalf("Shell ulimit -n = %q, want 128", strings.TrimSpace(shellOut.Stdout()))
	}

	handle, err := sb.ExecStream(ctx, "sh", []string{"-c", "ulimit -n"}, limits)
	if err != nil {
		t.Fatalf("ExecStream: %v", err)
	}
	defer handle.Close()
	streamOut, err := handle.Collect(ctx)
	if err != nil {
		t.Fatalf("ExecStream Collect: %v", err)
	}
	if strings.TrimSpace(streamOut.Stdout()) != "128" {
		t.Fatalf("ExecStream ulimit -n = %q, want 128", strings.TrimSpace(streamOut.Stdout()))
	}

	shellHandle, err := sb.ShellStream(ctx, "ulimit -n", limits)
	if err != nil {
		t.Fatalf("ShellStream: %v", err)
	}
	defer shellHandle.Close()
	shellStreamOut, err := shellHandle.Collect(ctx)
	if err != nil {
		t.Fatalf("ShellStream Collect: %v", err)
	}
	if strings.TrimSpace(shellStreamOut.Stdout()) != "128" {
		t.Fatalf("ShellStream ulimit -n = %q, want 128", strings.TrimSpace(shellStreamOut.Stdout()))
	}
}

// TestExecDefaultRlimits verifies the default-workload entry points apply
// per-exec limits.
func TestExecDefaultRlimits(t *testing.T) {
	ctx := integrationCtx(t)
	name := "go-sdk-execdefault-rlimit-" + t.Name()

	sb, err := createSandbox(t, ctx, name,
		microsandbox.WithImage(goIntegrationImage),
		microsandbox.WithEntrypoint("/bin/sh"),
		microsandbox.WithCmd("-c", "ulimit -n"),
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

	limits := microsandbox.WithExecRlimits(microsandbox.Rlimit{
		Resource: microsandbox.RlimitNofile, Soft: 128, Hard: 128,
	})

	out, err := sb.ExecDefault(ctx, limits)
	if err != nil {
		t.Fatalf("ExecDefault: %v", err)
	}
	if strings.TrimSpace(out.Stdout()) != "128" {
		t.Fatalf("ExecDefault ulimit -n = %q, want 128", strings.TrimSpace(out.Stdout()))
	}

	handle, err := sb.ExecDefaultStream(ctx, limits)
	if err != nil {
		t.Fatalf("ExecDefaultStream: %v", err)
	}
	defer handle.Close()
	streamOut, err := handle.Collect(ctx)
	if err != nil {
		t.Fatalf("ExecDefaultStream Collect: %v", err)
	}
	if strings.TrimSpace(streamOut.Stdout()) != "128" {
		t.Fatalf("ExecDefaultStream ulimit -n = %q, want 128", strings.TrimSpace(streamOut.Stdout()))
	}
}

// TestExecStdinBytesPreservesBinary verifies that non-UTF-8 stdin bytes
// round-trip through the base64 FFI field without text conversion.
func TestExecStdinBytesPreservesBinary(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	payload := []byte{0xff, 0x00, 0xfe, 0x80, 0x01}
	out, err := sb.Exec(ctx, "cat", nil, microsandbox.WithExecStdinBytes(payload))
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !bytes.Equal(out.StdoutBytes(), payload) {
		t.Fatalf("stdout = %v, want %v", out.StdoutBytes(), payload)
	}
}
