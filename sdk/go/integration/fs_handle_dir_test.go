//go:build integration && microsandbox_ffi_path

package integration

import (
	"strings"
	"testing"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// fsDirLimit returns a pointer to a directory batch limit without a separate
// helper variable at every call site.
func fsDirLimit(value uint32) *uint32 {
	return &value
}

// TestFsHandleReadDirBatches walks a directory in small batches and verifies
// concatenating them yields every entry exactly once.
func TestFsHandleReadDirBatches(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-batches"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Cleanup(func() { _ = fs.RemoveDir(ctx, dir) })

	names := []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"}
	want := make(map[string]bool, len(names))
	for _, name := range names {
		path := dir + "/" + name
		if err := fs.WriteString(ctx, path, name); err != nil {
			t.Fatalf("Write %s: %v", path, err)
		}
		want[path] = true
	}

	handle, err := fs.OpenDir(ctx, dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	seen := make(map[string]int, len(names))
	batches := 0
	for {
		entries, err := handle.ReadDir(ctx, fsDirLimit(2))
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) == 0 {
			break
		}
		batches++
		if batches > len(names) {
			t.Fatalf("ReadDir returned %d non-empty batches for %d entries", batches, len(names))
		}
		for _, entry := range entries {
			seen[entry.Path]++
		}
	}
	if batches < 2 {
		t.Errorf("expected multiple batches, got %d", batches)
	}
	if len(seen) != len(want) {
		t.Errorf("saw %d distinct entries, want %d: %v", len(seen), len(want), seen)
	}
	for path := range want {
		if seen[path] != 1 {
			t.Errorf("entry %q observed %d times, want exactly once", path, seen[path])
		}
	}

	// The exhausted handle keeps returning an empty final batch.
	entries, err := handle.ReadDir(ctx, fsDirLimit(2))
	if err != nil {
		t.Fatalf("ReadDir after exhaustion: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("ReadDir after exhaustion returned %d entries, want 0", len(entries))
	}
}

// TestFsHandleReadDirDefaultLimit verifies a nil limit uses the guest default
// and returns every entry of a small directory in one batch.
func TestFsHandleReadDirDefaultLimit(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-default"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Cleanup(func() { _ = fs.RemoveDir(ctx, dir) })

	names := []string{"one.txt", "two.txt", "three.txt"}
	for _, name := range names {
		if err := fs.WriteString(ctx, dir+"/"+name, name); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
	}

	handle, err := fs.OpenDir(ctx, dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	entries, err := handle.ReadDir(ctx, nil)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != len(names) {
		t.Fatalf("ReadDir(nil) returned %d entries, want %d: %v", len(entries), len(names), entries)
	}
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		seen[entry.Path] = true
	}
	for _, name := range names {
		path := dir + "/" + name
		if !seen[path] {
			t.Errorf("entry %q missing from the default-limit batch: %v", path, entries)
		}
	}

	empty, err := handle.ReadDir(ctx, nil)
	if err != nil {
		t.Fatalf("final ReadDir: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("final ReadDir returned %d entries, want 0", len(empty))
	}
}

// TestFsHandleReadDirEmpty verifies an empty directory returns no entries for
// both the default and an explicit limit.
func TestFsHandleReadDirEmpty(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-empty"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Cleanup(func() { _ = fs.RemoveDir(ctx, dir) })

	handle, err := fs.OpenDir(ctx, dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	for _, limit := range []*uint32{nil, fsDirLimit(4)} {
		entries, err := handle.ReadDir(ctx, limit)
		if err != nil {
			t.Fatalf("ReadDir(%v): %v", limit, err)
		}
		if len(entries) != 0 {
			t.Errorf("ReadDir(%v) returned %d entries, want 0", limit, len(entries))
		}
	}
}

// TestFsHandleReadDirFileHandleError verifies reading a file handle surfaces
// the guest error and leaves the handle usable.
func TestFsHandleReadDirFileHandleError(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-handle-dir-file.txt"
	if err := fs.WriteString(ctx, path, "not a directory"); err != nil {
		t.Fatalf("Write: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	if _, err := handle.ReadDir(ctx, nil); !microsandbox.IsKind(err, microsandbox.ErrFilesystem) {
		t.Fatalf("ReadDir on a file handle = %v, want ErrFilesystem from the guest", err)
	}
	if _, err := handle.Stat(ctx); err != nil {
		t.Errorf("Stat after the rejected ReadDir: %v", err)
	}
}

// TestFsHandleReadDirMetadata verifies every entry carries the full #2350
// metadata and reports symlinks as symlinks.
func TestFsHandleReadDirMetadata(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-meta"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	t.Cleanup(func() { _ = fs.RemoveDir(ctx, dir) })
	if err := fs.WriteString(ctx, dir+"/file.txt", "directory handle metadata"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := sb.Exec(ctx, "ln", []string{"-s", "file.txt", dir + "/link"}); err != nil {
		t.Fatalf("ln: %v", err)
	}

	handle, err := fs.OpenDir(ctx, dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	entries, err := handle.ReadDir(ctx, nil)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var fileEntry, linkEntry *microsandbox.FsEntry
	for i := range entries {
		switch {
		case strings.HasSuffix(entries[i].Path, "file.txt"):
			fileEntry = &entries[i]
		case strings.HasSuffix(entries[i].Path, "link"):
			linkEntry = &entries[i]
		}
	}
	if fileEntry == nil || linkEntry == nil {
		t.Fatalf("entries missing: %#v", entries)
	}
	if fileEntry.Kind != microsandbox.FsEntryKindFile {
		t.Errorf("file kind = %q, want %q", fileEntry.Kind, microsandbox.FsEntryKindFile)
	}
	if fileEntry.Size != int64(len("directory handle metadata")) {
		t.Errorf("file size = %d, want %d", fileEntry.Size, len("directory handle metadata"))
	}
	if fileEntry.Mode == 0 {
		t.Error("file mode = 0; the guest should report permission bits")
	}
	if fileEntry.ModTime.IsZero() || fileEntry.AccessTime.IsZero() {
		t.Errorf("file times = %v / %v; want guest timestamps", fileEntry.ModTime, fileEntry.AccessTime)
	}
	// Root-owned files report 0; the values must still decode without error.
	_ = fileEntry.UID
	_ = fileEntry.GID
	if linkEntry.Kind != microsandbox.FsEntryKindSymlink {
		t.Errorf("link kind = %q, want %q", linkEntry.Kind, microsandbox.FsEntryKindSymlink)
	}
}
