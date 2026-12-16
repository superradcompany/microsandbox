package microsandbox

import (
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestFsEntryFields(t *testing.T) {
	e := FsEntry{Path: "/tmp/foo", Kind: "file", Size: 42, Mode: 0o644}
	if e.Path != "/tmp/foo" {
		t.Errorf("Path: got %q", e.Path)
	}
	if e.Kind != "file" {
		t.Errorf("Kind: got %q", e.Kind)
	}
	if e.Size != 42 {
		t.Errorf("Size: got %d", e.Size)
	}
	if e.Mode != 0o644 {
		t.Errorf("Mode: got %o", e.Mode)
	}
}

func TestFsStatFields(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	st := FsStat{
		Path:    "/tmp/bar",
		Size:    100,
		Mode:    0o755,
		ModTime: now,
		IsDir:   false,
	}
	if st.Path != "/tmp/bar" {
		t.Errorf("Path: got %q", st.Path)
	}
	if st.Size != 100 {
		t.Errorf("Size: got %d", st.Size)
	}
	if st.Mode != 0o755 {
		t.Errorf("Mode: got %o", st.Mode)
	}
	if !st.ModTime.Equal(now) {
		t.Errorf("ModTime: got %v, want %v", st.ModTime, now)
	}
	if st.IsDir {
		t.Error("IsDir should be false")
	}
}

func TestFsStatIsDir(t *testing.T) {
	st := FsStat{IsDir: true}
	if !st.IsDir {
		t.Error("IsDir should be true")
	}
}

func TestFsStatZeroModTime(t *testing.T) {
	st := FsStat{}
	if !st.ModTime.IsZero() {
		t.Error("zero-value ModTime should be zero time")
	}
}

func TestFsEntryFromFFIMapsMetadata(t *testing.T) {
	accessed := int64(1760000000)
	modified := int64(1760000001)
	got := fsEntryFromFFI(ffi.FsEntry{
		Path:         "/tmp/a",
		Kind:         "symlink",
		Size:         7,
		Mode:         0o777,
		UID:          1000,
		GID:          1001,
		AccessedUnix: &accessed,
		ModifiedUnix: &modified,
	})

	if got.Kind != FsEntryKindSymlink || got.UID != 1000 || got.GID != 1001 {
		t.Fatalf("entry = %#v", got)
	}
	if got.Size != 7 || got.Mode != 0o777 {
		t.Fatalf("size/mode = %d/%o", got.Size, got.Mode)
	}
	if !got.AccessTime.Equal(time.Unix(accessed, 0)) ||
		!got.ModTime.Equal(time.Unix(modified, 0)) {
		t.Fatalf("times = %v / %v", got.AccessTime, got.ModTime)
	}
}

func TestFsStatFromFFIMapsKindAndMetadata(t *testing.T) {
	accessed := int64(1760000000)
	modified := int64(1760000001)
	created := int64(1760000002)
	got := fsStatFromFFI("/tmp/dir", &ffi.FsStat{
		Kind:         "directory",
		Size:         4096,
		Mode:         0o555,
		UID:          0,
		GID:          0,
		Readonly:     true,
		AccessedUnix: &accessed,
		ModifiedUnix: &modified,
		CreatedUnix:  &created,
	})

	if got.Path != "/tmp/dir" || got.Kind != FsEntryKindDirectory || !got.IsDir {
		t.Fatalf("stat = %#v", got)
	}
	if !got.Readonly {
		t.Fatal("Readonly was not mapped")
	}
	if !got.AccessTime.Equal(time.Unix(accessed, 0)) ||
		!got.ModTime.Equal(time.Unix(modified, 0)) ||
		!got.CreateTime.Equal(time.Unix(created, 0)) {
		t.Fatalf("times = %v / %v / %v", got.AccessTime, got.ModTime, got.CreateTime)
	}
}

func TestFsStatFromFFINonDirectoryWithoutCreated(t *testing.T) {
	got := fsStatFromFFI("/tmp/file", &ffi.FsStat{
		Kind:         "file",
		Size:         3,
		Mode:         0o644,
		Readonly:     false,
		AccessedUnix: nil,
		ModifiedUnix: nil,
		CreatedUnix:  nil,
	})

	if got.Kind != FsEntryKindFile {
		t.Fatalf("Kind = %q", got.Kind)
	}
	if got.IsDir {
		t.Fatal("IsDir = true for a non-directory kind")
	}
	if !got.CreateTime.IsZero() {
		t.Fatalf("absent CreatedUnix should yield zero CreateTime: %v", got.CreateTime)
	}
}
