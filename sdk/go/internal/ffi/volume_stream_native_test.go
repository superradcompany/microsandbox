//go:build microsandbox_ffi_path

package ffi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

// TestAbandonedCloudVolumeWriteStreamOpenAbortsUpload deterministically verifies
// that when awaitNativeResult abandons a published volume write stream handle
// after caller cancellation, abandonVolumeFsWriteStreamOpen aborts the native
// stream without finalizing a 0-byte HTTP PUT.
func TestAbandonedCloudVolumeWriteStreamOpenAbortsUpload(t *testing.T) {
	libraryPath := os.Getenv("MICROSANDBOX_FFI_PATH")
	if libraryPath == "" {
		t.Skip("MICROSANDBOX_FFI_PATH not set")
	}
	if err := Load(libraryPath); err != nil {
		t.Fatalf("Load: %v", err)
	}

	const volumeID = "66666666-6666-6666-6666-666666666666"
	putStarted := make(chan struct{}, 1)
	putAborted := make(chan error, 1)
	completedUploads := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			putStarted <- struct{}{}
			data, err := io.ReadAll(r.Body)
			if err != nil {
				putAborted <- err
				return
			}
			completedUploads <- string(data)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	remote, err := defaultLibrary().NewContext(struct {
		Kind   string `json:"kind"`
		URL    string `json:"url"`
		APIKey string `json:"apiKey"`
	}{
		Kind:   "remote",
		URL:    server.URL,
		APIKey: "cloud-key",
	})
	if err != nil {
		t.Fatalf("NewContext: %v", err)
	}
	resources, err := remote.Resources(ctx, "volume_get", "vol", nil)
	if err != nil || len(resources) != 1 {
		t.Fatalf("Resources(volume_get): %d, %v", len(resources), err)
	}
	handle, err := OpenVolumeFsWriteStream(ctx, resources[0], "", "abandoned.bin", "")
	if err != nil {
		t.Fatalf("OpenVolumeFsWriteStream: %v", err)
	}

	// Deterministic publication barrier: the stream handle is registered and
	// the server has accepted the live chunked PUT request.
	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cloud PUT to start")
	}

	// Drive the exact cancellation-abandonment path against the live handle.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	done := make(chan nativeCallResult)
	cancelled := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		out, err := awaitNativeResult(
			canceledCtx,
			done,
			func() { close(cancelled) },
			abandonVolumeFsWriteStreamOpen(handle.lib(), "volume_fs_write_stream"),
		)
		if out != "" || !errors.Is(err, context.Canceled) {
			t.Errorf("awaitNativeResult = %q, %v; want context.Canceled", out, err)
		}
	}()
	<-cancelled
	done <- nativeCallResult{out: fmt.Sprintf(`{"stream_handle":%d}`, uint64(handle.handle))}
	<-finished

	select {
	case <-putAborted:
	case body := <-completedUploads:
		t.Fatalf("abandoned WriteStream open finalized upload with body %q", body)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for abandoned PUT to abort")
	}
}
