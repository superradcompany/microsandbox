package ffi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFsEntryDecodesMetadataFields(t *testing.T) {
	raw := []byte(`{
		"path":"/tmp/a","kind":"symlink","size":7,"mode":511,
		"uid":1000,"gid":1001,
		"accessed_unix":1760000000,"modified_unix":1760000001
	}`)

	var entry FsEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.UID != 1000 || entry.GID != 1001 {
		t.Fatalf("owner = %d:%d", entry.UID, entry.GID)
	}
	if !entry.AccessTime().Equal(time.Unix(1760000000, 0)) {
		t.Fatalf("AccessTime = %v", entry.AccessTime())
	}
	if !entry.ModTime().Equal(time.Unix(1760000001, 0)) {
		t.Fatalf("ModTime = %v", entry.ModTime())
	}
}

// TestFsEntryDecodesLegacyResponse covers the compact msb_fs_list fallback:
// an older native provider omits metadata keys, so they decode as zero values.
func TestFsEntryDecodesLegacyResponse(t *testing.T) {
	raw := []byte(`{"path":"/tmp/a","kind":"file","size":1,"mode":420}`)

	var entry FsEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Path != "/tmp/a" || entry.Kind != "file" || entry.Size != 1 || entry.Mode != 420 {
		t.Fatalf("compact entry = %#v", entry)
	}
	if entry.UID != 0 || entry.GID != 0 {
		t.Fatalf("legacy owner = %d:%d", entry.UID, entry.GID)
	}
	if !entry.AccessTime().IsZero() || !entry.ModTime().IsZero() {
		t.Fatalf("legacy times = %v / %v", entry.AccessTime(), entry.ModTime())
	}
}

func TestFsStatDecodesMetadataFields(t *testing.T) {
	raw := []byte(`{
		"kind":"directory","size":4096,"mode":365,"uid":0,"gid":0,
		"readonly":true,
		"accessed_unix":1760000000,"modified_unix":1760000001,
		"created_unix":1760000002
	}`)

	var stat FsStat
	if err := json.Unmarshal(raw, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Kind != "directory" || !stat.Readonly {
		t.Fatalf("stat = %#v", stat)
	}
	if !stat.AccessTime().Equal(time.Unix(1760000000, 0)) {
		t.Fatalf("AccessTime = %v", stat.AccessTime())
	}
	if !stat.ModTime().Equal(time.Unix(1760000001, 0)) {
		t.Fatalf("ModTime = %v", stat.ModTime())
	}
	if !stat.CreatedTime().Equal(time.Unix(1760000002, 0)) {
		t.Fatalf("CreatedTime = %v", stat.CreatedTime())
	}
}

func TestFsStatDecodesLegacyResponse(t *testing.T) {
	raw := []byte(`{
		"kind":"file","size":1,"mode":420,"readonly":false,
		"modified_unix":1760000001
	}`)

	var stat FsStat
	if err := json.Unmarshal(raw, &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Kind != "file" {
		t.Fatalf("Kind = %q", stat.Kind)
	}
	if stat.UID != 0 || stat.GID != 0 {
		t.Fatalf("legacy owner = %d:%d", stat.UID, stat.GID)
	}
	if !stat.AccessTime().IsZero() || !stat.CreatedTime().IsZero() {
		t.Fatalf("legacy times = %v / %v", stat.AccessTime(), stat.CreatedTime())
	}
	if stat.ModTime().IsZero() {
		t.Fatal("legacy modified_unix should still populate ModTime")
	}
}

func TestDecodeFsHandleAcceptsARegisteredId(t *testing.T) {
	handle, err := decodeFsHandle(`{"handle":41}`, "fs_open_file")
	if err != nil {
		t.Fatal(err)
	}
	if handle != 41 {
		t.Fatalf("handle = %d, want 41", handle)
	}
}

// TestDecodeFsHandleRejectsZeroAndMalformedResponses covers the two ways an
// open response cannot be trusted: an id the registry never allocates (ids
// start at 1) and a payload that does not decode.
func TestDecodeFsHandleRejectsZeroAndMalformedResponses(t *testing.T) {
	_, err := decodeFsHandle(`{"handle":0}`, "fs_open_file")
	if err == nil || !strings.Contains(err.Error(), "invalid handle") {
		t.Fatalf("zero handle err = %v, want an invalid-handle error", err)
	}

	_, err = decodeFsHandle(`{"handle":`, "fs_open_dir")
	if err == nil || !strings.Contains(err.Error(), "parse fs_open_dir") {
		t.Fatalf("malformed err = %v, want a parse error for fs_open_dir", err)
	}
}
