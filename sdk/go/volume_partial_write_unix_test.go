//go:build microsandbox_ffi_path && unix

package microsandbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestVolumeFsLocalWriteReportsPartialByteCount(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fifoPath := filepath.Join(root, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	// Open the read end concurrently so WriteStream's O_WRONLY open does not block,
	// read one small slice, and close the read end to force a partial write + EPIPE.
	readerErr := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
		if err != nil {
			readerErr <- err
			return
		}
		// Drain one 64 KiB write chunk before closing so the first write completes
		// regardless of OS FIFO buffer size and the next chunk hits EPIPE.
		buf := make([]byte, 64*1024)
		_, _ = io.ReadFull(f, buf)
		readerErr <- f.Close()
	}()

	fs := &VolumeFs{root: root}
	sink, err := fs.WriteStream(ctx, "pipe")
	if err != nil {
		t.Fatalf("WriteStream(fifo): %v", err)
	}
	defer sink.Abort()

	payload := bytes.Repeat([]byte("p"), 512*1024)
	n, writeErr := sink.Write(payload)
	if rErr := <-readerErr; rErr != nil {
		t.Fatalf("FIFO reader: %v", rErr)
	}
	if !errors.Is(writeErr, syscall.EPIPE) {
		t.Fatalf("Write(fifo) err = %v, want EPIPE", writeErr)
	}
	if n <= 0 || n >= len(payload) {
		t.Fatalf("Write(fifo) partial count = %d, want 0 < n < %d", n, len(payload))
	}
}

func TestVolumeFsLocalCloseWaitsForCanceledWrite(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fifoPath := filepath.Join(root, "stalled-pipe")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	startDrain := make(chan struct{})
	readerOpened := make(chan struct{})
	readerDone := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		f, err := os.OpenFile(fifoPath, os.O_RDONLY, 0)
		close(readerOpened)
		if err != nil {
			readerDone <- struct {
				n   int
				err error
			}{0, err}
			return
		}
		defer f.Close()
		<-startDrain
		data, rErr := io.ReadAll(f)
		readerDone <- struct {
			n   int
			err error
		}{len(data), rErr}
	}()

	fs := &VolumeFs{root: root}
	sink, err := fs.WriteStream(ctx, "stalled-pipe")
	if err != nil {
		t.Fatalf("WriteStream(fifo): %v", err)
	}
	<-readerOpened

	// Write enough bytes to exceed the OS FIFO buffer so the blocking worker stalls.
	payload := bytes.Repeat([]byte("s"), 256*1024)
	writeCtx, cancelWrite := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelWrite()
	if err := sink.WriteCtx(writeCtx, payload); !IsKind(err, ErrCancelled) {
		close(startDrain)
		t.Fatalf("WriteCtx(stalled fifo) = %v, want ErrCancelled", err)
	}

	// Close must wait for the still-blocked local writer worker rather than
	// returning success while the worker is still active.
	closeDone := make(chan error, 1)
	go func() { closeDone <- sink.Close(ctx) }()
	select {
	case err := <-closeDone:
		close(startDrain)
		t.Fatalf("Close returned early (%v) while canceled local write worker was still blocked", err)
	case <-time.After(60 * time.Millisecond):
	}

	// Unblock the FIFO reader; Close should now complete cleanly after the worker finishes.
	close(startDrain)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close after draining stalled fifo: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Close after draining FIFO")
	}

	res := <-readerDone
	if res.err != nil {
		t.Fatalf("FIFO reader: %v", res.err)
	}
	if res.n != len(payload) {
		t.Fatalf("FIFO reader received %d bytes, want %d", res.n, len(payload))
	}
}
