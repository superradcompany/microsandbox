//go:build integration && microsandbox_ffi_path

package integration

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestFsHandleReadStreamAtOffset streams from a non-zero offset, first with an
// explicit bound and then to EOF, and verifies the ranges match.
func TestFsHandleReadStreamAtOffset(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-read.txt"
	const content = "0123456789abcdef"
	if err := fs.WriteString(ctx, path, content); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	bounded, err := handle.ReadStreamAt(ctx, 5, fsHandleLength(4))
	if err != nil {
		t.Fatalf("ReadStreamAt bounded: %v", err)
	}
	var got bytes.Buffer
	if _, err := bounded.CopyTo(ctx, &got); err != nil {
		_ = bounded.Close()
		t.Fatalf("CopyTo bounded: %v", err)
	}
	if err := bounded.Close(); err != nil {
		t.Fatalf("Close bounded stream: %v", err)
	}
	if got.String() != "5678" {
		t.Errorf("bounded stream = %q, want %q", got.String(), "5678")
	}

	toEOF, err := handle.ReadStreamAt(ctx, 5, nil)
	if err != nil {
		t.Fatalf("ReadStreamAt to EOF: %v", err)
	}
	got.Reset()
	if _, err := toEOF.CopyTo(ctx, &got); err != nil {
		_ = toEOF.Close()
		t.Fatalf("CopyTo to EOF: %v", err)
	}
	if err := toEOF.Close(); err != nil {
		t.Fatalf("Close to-EOF stream: %v", err)
	}
	if got.String() != "56789abcdef" {
		t.Errorf("stream to EOF = %q, want %q", got.String(), "56789abcdef")
	}

	// A supplied zero length is a bound, not "read to EOF": the stream ends
	// immediately and delivers no bytes.
	empty, err := handle.ReadStreamAt(ctx, 5, fsHandleLength(0))
	if err != nil {
		t.Fatalf("ReadStreamAt zero length: %v", err)
	}
	got.Reset()
	if _, err := empty.CopyTo(ctx, &got); err != nil {
		_ = empty.Close()
		t.Fatalf("CopyTo zero length: %v", err)
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("Close zero-length stream: %v", err)
	}
	if got.Len() != 0 {
		t.Errorf("zero-length stream returned %d bytes, want 0", got.Len())
	}
}

// TestFsHandleWriteStreamAtOffset writes through a handle stream at an offset
// and verifies Close finalizes the write while preserving earlier bytes.
func TestFsHandleWriteStreamAtOffset(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-write.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.WriteStreamAt(ctx, 2, nil)
	if err != nil {
		t.Fatalf("WriteStreamAt: %v", err)
	}
	if err := stream.WriteCtx(ctx, []byte("XY")); err != nil {
		_ = stream.Close(ctx)
		t.Fatalf("WriteCtx: %v", err)
	}
	if err := stream.Close(ctx); err != nil {
		t.Fatalf("Close stream: %v", err)
	}

	got, err := fs.ReadString(ctx, path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "abXYef" {
		t.Errorf("content = %q, want %q", got, "abXYef")
	}
}

// TestFsHandleReadStreamAtEarlyClose verifies an early close releases the
// stream handle without closing the filesystem handle it came from.
func TestFsHandleReadStreamAtEarlyClose(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-early-close.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.ReadStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadStreamAt: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close stream: %v", err)
	}
	if _, err := stream.Recv(ctx); !microsandbox.IsKind(err, microsandbox.ErrInvalidHandle) {
		t.Fatalf("Recv after Close = %v, want ErrInvalidHandle", err)
	}
	if _, err := handle.Stat(ctx); err != nil {
		t.Fatalf("Stat after stream Close: %v", err)
	}
}

// TestFsHandleReadStreamAtCloseReleasesHandle closes a large stream after one
// chunk and verifies the guest cancels the read so the handle stays usable.
func TestFsHandleReadStreamAtCloseReleasesHandle(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-close-lock.bin"
	// Keep the transfer larger than the negotiated read window after the first chunk.
	const fileMiB = 32
	out, err := sb.Exec(ctx, "dd", []string{"if=/dev/zero", "of=" + path, "bs=1048576", "count=" + strconv.Itoa(fileMiB)})
	if err != nil {
		t.Fatalf("create large file: %v", err)
	}
	cleanupGuestPath(t, "large file", func() error { return fs.Remove(ctx, path) })
	if out.ExitCode() != 0 {
		t.Fatalf("create large file: dd exited %d: %s", out.ExitCode(), out.Stderr())
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.ReadStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadStreamAt: %v", err)
	}
	chunk, err := stream.Recv(ctx)
	if err != nil {
		_ = stream.Close()
		t.Fatalf("Recv: %v", err)
	}
	if len(chunk) == 0 {
		_ = stream.Close()
		t.Fatal("Recv returned no data")
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close stream: %v", err)
	}

	statCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stat, err := handle.Stat(statCtx)
	if err != nil {
		t.Fatalf("Stat after stream Close: %v", err)
	}
	if stat.Size != fileMiB<<20 {
		t.Errorf("Size after stream Close = %d, want %d", stat.Size, fileMiB<<20)
	}
}

// TestFsHandleReadStreamAtRecvCancelled cancels a recv and verifies the stream
// stays usable afterwards.
func TestFsHandleReadStreamAtRecvCancelled(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-recv-cancel.txt"
	const content = "cancellation leaves this readable"
	if err := fs.WriteString(ctx, path, content); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.ReadStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadStreamAt: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close() })

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := stream.Recv(canceled); !microsandbox.IsKind(err, microsandbox.ErrCancelled) {
		t.Fatalf("Recv with cancelled context = %v, want ErrCancelled", err)
	}

	// The existing stream rules keep a cancelled recv's stream registered and
	// usable. The chunk may already have been consumed and discarded by the
	// cancellation race, so only require that the stream still responds.
	if _, err := stream.Recv(ctx); err != nil {
		t.Fatalf("Recv after cancellation: %v", err)
	}

	// The filesystem handle survives the cancelled stream operation: a fresh
	// stream from the same handle still sees the whole file.
	fresh, err := handle.ReadStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("ReadStreamAt after cancellation: %v", err)
	}
	var got bytes.Buffer
	if _, err := fresh.CopyTo(ctx, &got); err != nil {
		_ = fresh.Close()
		t.Fatalf("CopyTo after cancellation: %v", err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatalf("Close fresh stream: %v", err)
	}
	if got.String() != content {
		t.Errorf("fresh stream = %q, want %q", got.String(), content)
	}
}

// TestFsHandleWriteStreamAtWriteCancelled cancels a chunk write and verifies
// the stream and the filesystem handle stay usable.
func TestFsHandleWriteStreamAtWriteCancelled(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-write-cancel.txt"
	if err := fs.WriteString(ctx, path, "abcdefgh"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.WriteStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("WriteStreamAt: %v", err)
	}
	t.Cleanup(func() { _ = stream.Close(ctx) })

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := stream.WriteCtx(canceled, []byte("ZZ")); !microsandbox.IsKind(err, microsandbox.ErrCancelled) {
		t.Fatalf("WriteCtx with cancelled context = %v, want ErrCancelled", err)
	}

	// A cancelled chunk write leaves the stream registered: close it and then
	// overwrite the same range positionally to show the handle survived.
	if err := stream.Close(ctx); err != nil {
		t.Fatalf("Close stream after cancellation: %v", err)
	}
	if err := handle.WriteAt(ctx, 0, []byte("ok")); err != nil {
		t.Fatalf("WriteAt after cancelled write: %v", err)
	}
	got, err := fs.ReadString(ctx, path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if len(got) != len("abcdefgh") || got[:2] != "ok" {
		t.Errorf("content = %q, want the first two bytes replaced with %q", got, "ok")
	}
}

// TestFsHandleWriteStreamAtBoundRejectsOutOfRangeChunks verifies that the
// declared length caps each chunk before it reaches the guest, so a zero-length
// or oversized write cannot change the file.
func TestFsHandleWriteStreamAtBoundRejectsOutOfRangeChunks(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-bound.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	zero, err := handle.WriteStreamAt(ctx, 1, fsHandleLength(0))
	if err != nil {
		t.Fatalf("WriteStreamAt zero length: %v", err)
	}
	if err := zero.WriteCtx(ctx, []byte("X")); !microsandbox.IsKind(err, microsandbox.ErrInvalidArgument) {
		_ = zero.Close(ctx)
		t.Fatalf("WriteCtx on zero-length stream = %v, want ErrInvalidArgument", err)
	}
	if err := zero.Close(ctx); err != nil {
		t.Fatalf("Close zero-length stream: %v", err)
	}

	oversized, err := handle.WriteStreamAt(ctx, 1, fsHandleLength(2))
	if err != nil {
		t.Fatalf("WriteStreamAt bounded: %v", err)
	}
	if err := oversized.WriteCtx(ctx, []byte("XYZ")); !microsandbox.IsKind(err, microsandbox.ErrInvalidArgument) {
		_ = oversized.Close(ctx)
		t.Fatalf("WriteCtx oversized chunk = %v, want ErrInvalidArgument", err)
	}
	if err := oversized.Close(ctx); err == nil {
		t.Fatal("Close short write = nil, want a length-mismatch error")
	}

	got, err := fs.ReadString(ctx, path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "abcdef" {
		t.Errorf("content = %q, want %q", got, "abcdef")
	}
}

// TestFsHandleWriteStreamAtCloseCancelled cancels the finalizing close and
// verifies the write stream is released while the filesystem handle remains
// usable.
func TestFsHandleWriteStreamAtCloseCancelled(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-stream-close-cancel.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	stream, err := handle.WriteStreamAt(ctx, 0, nil)
	if err != nil {
		t.Fatalf("WriteStreamAt: %v", err)
	}
	if err := stream.WriteCtx(ctx, []byte("XY")); err != nil {
		_ = stream.Close(ctx)
		t.Fatalf("WriteCtx: %v", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := stream.Close(canceled); !microsandbox.IsKind(err, microsandbox.ErrCancelled) {
		t.Fatalf("Close with cancelled context = %v, want ErrCancelled", err)
	}

	// Write-stream close removes the registry entry before finalizing, so the
	// stream is already released: a second close reports ErrInvalidHandle while
	// the filesystem handle itself stays usable.
	if err := stream.Close(ctx); !microsandbox.IsKind(err, microsandbox.ErrInvalidHandle) {
		t.Fatalf("second Close after cancelled close = %v, want ErrInvalidHandle", err)
	}
	if _, err := handle.Stat(ctx); err != nil {
		t.Fatalf("Stat after cancelled stream close: %v", err)
	}
}
