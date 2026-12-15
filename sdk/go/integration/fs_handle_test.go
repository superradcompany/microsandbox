//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"os"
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

// TestFsHandleOpenDirStatClose opens a directory handle, stats it, closes it.
func TestFsHandleOpenDirStatClose(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	handle, err := fs.OpenDir(ctx, "/tmp")
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}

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
