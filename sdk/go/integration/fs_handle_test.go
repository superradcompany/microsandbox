//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestFsHandleOpenFileStatClose opens a file handle, stats it, closes it, and
// verifies the closed-handle behavior against the real runtime.
func TestFsHandleOpenFileStatClose(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-open.txt"
	if err := fs.WriteString(ctx, path, "handle-payload"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	// Close on failure too: an early Fatalf must not leak the retained run.
	// Close is idempotent, so this is a no-op after the happy-path close.
	t.Cleanup(func() { _ = handle.Close() })

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.Path != path {
		t.Errorf("Path = %q, want %q", stat.Path, path)
	}
	if stat.Kind != microsandbox.FsEntryKindFile || stat.IsDir {
		t.Errorf("kind = %q isDir=%v", stat.Kind, stat.IsDir)
	}
	if stat.Size != int64(len("handle-payload")) {
		t.Errorf("Size = %d, want %d", stat.Size, len("handle-payload"))
	}
	if stat.Mode == 0 {
		t.Error("Mode = 0; the guest should report permission bits")
	}

	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("second Close = %v, want a no-op", err)
	}
	if _, err := handle.Stat(ctx); !microsandbox.IsKind(err, microsandbox.ErrInvalidHandle) {
		t.Fatalf("Stat after Close = %v, want ErrInvalidHandle", err)
	}
}

// TestFsHandleOpenFileCreateModeUser verifies the guest applies creation
// attributes: a Create open with Mode and User produces a file that the named
// guest user owns with the requested permission bits. The mode is checked
// through the open handle, so it also covers the guest-side create path that
// the FFI option decoder feeds.
func TestFsHandleOpenFileCreateModeUser(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	// Resolve the requested user's ids in the guest rather than assuming a
	// fixed uid/gid for the image.
	user := "nobody"
	uidOut, err := sb.Exec(ctx, "id", []string{"-u", user})
	if err != nil {
		t.Fatalf("id -u %s: %v", user, err)
	}
	uid, err := strconv.ParseUint(strings.TrimSpace(uidOut.Stdout()), 10, 32)
	if err != nil {
		t.Fatalf("parse id -u %s output %q: %v", user, uidOut.Stdout(), err)
	}
	gidOut, err := sb.Exec(ctx, "id", []string{"-g", user})
	if err != nil {
		t.Fatalf("id -g %s: %v", user, err)
	}
	gid, err := strconv.ParseUint(strings.TrimSpace(gidOut.Stdout()), 10, 32)
	if err != nil {
		t.Fatalf("parse id -g %s output %q: %v", user, gidOut.Stdout(), err)
	}

	const path = "/tmp/fs-handle-create-user.txt"
	t.Cleanup(func() { _ = fs.Remove(context.Background(), path) })

	// 0o600 differs from the guest's default create mode, and it survives the
	// usual umasks, so the assertion proves the requested mode was applied.
	mode := uint32(0o600)
	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{
		Write:  true,
		Create: true,
		Mode:   &mode,
		User:   &user,
	})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	// Close on failure too: an early Fatalf must not leak the retained run.
	// Close is idempotent, so this is a no-op after the happy-path close.
	t.Cleanup(func() { _ = handle.Close() })

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := stat.Mode & 0o777; got != mode {
		t.Errorf("Mode = %#o, want %#o", got, mode)
	}
	if uint64(stat.UID) != uid || uint64(stat.GID) != gid {
		t.Errorf("ownership = %d:%d, want %d:%d for %s", stat.UID, stat.GID, uid, gid, user)
	}
}

// TestFsHandleOpenDirStatClose opens a directory handle, stats it, closes it.
func TestFsHandleOpenDirStatClose(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	handle, err := fs.OpenDir(ctx, "/tmp")
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	// Close on failure too: an early Fatalf must not leak the retained run.
	// Close is idempotent, so this is a no-op after the happy-path close.
	t.Cleanup(func() { _ = handle.Close() })

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if stat.Path != "/tmp" {
		t.Errorf("Path = %q, want /tmp", stat.Path)
	}
	if stat.Kind != microsandbox.FsEntryKindDirectory || !stat.IsDir {
		t.Errorf("kind = %q isDir=%v", stat.Kind, stat.IsDir)
	}

	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestFsHandleStatSurvivesSandboxClose verifies the handle retains the run
// that opened it: after the Sandbox Go object is closed, stat still reaches
// the guest. Closing the handle is what releases the retained run.
func TestFsHandleStatSurvivesSandboxClose(t *testing.T) {
	sb := newTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-retained.txt"
	if err := fs.WriteString(ctx, path, "retained-payload"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	// Close on failure too: an early Fatalf must not leak the retained run.
	// Closing the handle is also what releases the retained run, so this
	// covers a failure between the open and the explicit close below.
	t.Cleanup(func() { _ = handle.Close() })
	if err := sb.Close(); err != nil {
		t.Fatalf("Sandbox Close: %v", err)
	}

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat after Sandbox.Close: %v", err)
	}
	if stat.Size != int64(len("retained-payload")) {
		t.Errorf("Size = %d, want %d", stat.Size, len("retained-payload"))
	}

	if err := handle.Close(); err != nil {
		t.Fatalf("handle Close: %v", err)
	}
}

// TestFsHandleOpenRefusesRemoteSandbox verifies OpenFile and OpenDir refuse
// a remote sandbox with ErrUnsupportedOperation: owned handles are
// local-only.
func TestFsHandleOpenRefusesRemoteSandbox(t *testing.T) {
	url := os.Getenv("MSB_TEST_REMOTE_URL")
	key := os.Getenv("MSB_TEST_REMOTE_API_KEY")
	if url == "" || key == "" {
		t.Skip("requires MSB_TEST_REMOTE_URL and MSB_TEST_REMOTE_API_KEY for a reachable remote backend")
	}
	remote, err := microsandbox.NewRemoteContextWithURL(url, key)
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	sb, err := remote.Sandboxes().Create(context.Background(), "go-sdk-fs-handle-remote", microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("Create remote sandbox: %v", err)
	}
	defer func() {
		destroyCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sb.Destroy(destroyCtx)
	}()

	ctx := context.Background()
	if _, err := sb.FS().OpenFile(ctx, "/etc/hostname", microsandbox.FsOpenOptions{Read: true}); !microsandbox.IsKind(err, microsandbox.ErrUnsupportedOperation) {
		t.Errorf("OpenFile on remote sandbox = %v, want ErrUnsupportedOperation", err)
	}
	if _, err := sb.FS().OpenDir(ctx, "/etc"); !microsandbox.IsKind(err, microsandbox.ErrUnsupportedOperation) {
		t.Errorf("OpenDir on remote sandbox = %v, want ErrUnsupportedOperation", err)
	}
}
