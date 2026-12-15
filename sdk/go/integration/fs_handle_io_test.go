//go:build integration && microsandbox_ffi_path

package integration

import (
	"bytes"
	"strings"
	"testing"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// fsHandleLength returns a pointer to a read length without a separate helper
// variable at every call site.
func fsHandleLength(value uint64) *uint64 {
	return &value
}

// TestFsHandleReadAtMiddleRange reads an exact middle slice of a file.
func TestFsHandleReadAtMiddleRange(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-middle.txt"
	const content = "0123456789abcdef"
	if err := fs.WriteString(ctx, path, content); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	data, err := handle.ReadAt(ctx, 5, fsHandleLength(4))
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(data) != "5678" {
		t.Errorf("ReadAt(5, 4) = %q, want %q", data, "5678")
	}
}

// TestFsHandleReadAtZeroLength verifies a supplied zero length is a bounded
// read and stays distinct from a nil length, which reads to EOF.
func TestFsHandleReadAtZeroLength(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-zero.txt"
	if err := fs.WriteString(ctx, path, "payload"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	data, err := handle.ReadAt(ctx, 0, fsHandleLength(0))
	if err != nil {
		t.Fatalf("ReadAt zero length: %v", err)
	}
	if len(data) != 0 {
		t.Errorf("ReadAt(0, 0) returned %d bytes, want 0", len(data))
	}
}

// TestFsHandleReadAtToEOF reads a nil-length range from the start of a file.
func TestFsHandleReadAtToEOF(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-eof.txt"
	content := strings.Repeat("abcdefghij", 64)
	if err := fs.WriteString(ctx, path, content); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	data, err := handle.ReadAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if !bytes.Equal(data, []byte(content)) {
		t.Errorf("ReadAt(0, nil) returned %d bytes, want %d", len(data), len(content))
	}
}

// TestFsHandleReadAtPastEOF verifies short and empty reads past the file end.
func TestFsHandleReadAtPastEOF(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-past-eof.txt"
	const content = "abcdef"
	if err := fs.WriteString(ctx, path, content); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	remaining, err := handle.ReadAt(ctx, 4, fsHandleLength(10))
	if err != nil {
		t.Fatalf("ReadAt short range: %v", err)
	}
	if string(remaining) != "ef" {
		t.Errorf("ReadAt(4, 10) = %q, want %q", remaining, "ef")
	}

	empty, err := handle.ReadAt(ctx, 100, nil)
	if err != nil {
		t.Fatalf("ReadAt past EOF: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("ReadAt(100, nil) returned %d bytes, want 0", len(empty))
	}
}

// TestFsHandleWriteAtPersists writes at an offset, reopens the file, and
// verifies the guest observed the change.
func TestFsHandleWriteAtPersists(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-write.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if err := handle.WriteAt(ctx, 2, []byte("XY")); err != nil {
		_ = handle.Close()
		t.Fatalf("WriteAt: %v", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	got, err := fs.ReadString(ctx, path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "abXYef" {
		t.Errorf("content = %q, want %q", got, "abXYef")
	}
}

// TestFsHandleWriteAtDoesNotMoveRead writes through a read-write handle and
// verifies a later positional read still starts at the requested offset.
func TestFsHandleWriteAtDoesNotMoveRead(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-independent.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	if err := handle.WriteAt(ctx, 4, []byte("ZZ")); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	data, err := handle.ReadAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(data) != "abcdZZ" {
		t.Errorf("ReadAt(0, nil) = %q, want %q", data, "abcdZZ")
	}
}

// TestFsHandleReadAtLargeRange reads a range larger than the legacy 1 MiB
// fixed buffer through the owned response path.
func TestFsHandleReadAtLargeRange(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-io-large.bin"
	content := strings.Repeat("0123456789abcdef", (1<<20)/16+1024)

	stream, err := fs.WriteStream(ctx, path)
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	const chunkSize = 64 << 10
	for offset := 0; offset < len(content); offset += chunkSize {
		end := offset + chunkSize
		if end > len(content) {
			end = len(content)
		}
		if err := stream.WriteCtx(ctx, []byte(content[offset:end])); err != nil {
			_ = stream.Close(ctx)
			t.Fatalf("Write chunk: %v", err)
		}
	}
	if err := stream.Close(ctx); err != nil {
		t.Fatalf("Close stream: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	data, err := handle.ReadAt(ctx, 0, fsHandleLength(uint64(len(content))))
	if err != nil {
		t.Fatalf("ReadAt large range: %v", err)
	}
	if !bytes.Equal(data, []byte(content)) {
		t.Errorf("large ReadAt returned %d bytes, want %d", len(data), len(content))
	}
}
