package ffi

import (
	"strings"
	"testing"
)

// TestDecodeFsStreamHandleAcceptsARegisteredId pins the happy path: the stream
// registry allocates ids from 1, so a supplied nonzero id is used unchanged.
func TestDecodeFsStreamHandleAcceptsARegisteredId(t *testing.T) {
	handle, err := decodeFsStreamHandle(`{"stream_handle":42}`, "fs_handle_read_stream")
	if err != nil {
		t.Fatal(err)
	}
	if handle != 42 {
		t.Fatalf("stream handle = %d, want 42", handle)
	}
}

// TestDecodeFsStreamHandleRejectsZeroAndMalformedResponses covers the two ways
// a stream-open response cannot be trusted: an id the registry never allocates
// (ids start at 1) and a payload that does not decode.
func TestDecodeFsStreamHandleRejectsZeroAndMalformedResponses(t *testing.T) {
	_, err := decodeFsStreamHandle(`{"stream_handle":0}`, "fs_handle_read_stream")
	if err == nil || !strings.Contains(err.Error(), "invalid stream handle") {
		t.Fatalf("zero handle err = %v, want an invalid-stream-handle error", err)
	}

	_, err = decodeFsStreamHandle(`{"stream_handle":`, "fs_handle_write_stream")
	if err == nil || !strings.Contains(err.Error(), "parse fs_handle_write_stream") {
		t.Fatalf("malformed err = %v, want a parse error for fs_handle_write_stream", err)
	}
}
