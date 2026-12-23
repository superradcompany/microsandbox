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

// cleanupGuestPath registers a best-effort guest removal that reports failures
// instead of silently leaving state behind for a later run.
func cleanupGuestPath(t *testing.T, what string, remove func() error) {
	t.Helper()
	t.Cleanup(func() {
		if err := remove(); err != nil {
			t.Logf("cleanup %s: %v", what, err)
		}
	})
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
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })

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
// and eventually returns every entry; the default batch size is not assumed to
// cover the whole directory at once.
func TestFsHandleReadDirDefaultLimit(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-default"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })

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

	seen := make(map[string]int, len(names))
	for {
		entries, err := handle.ReadDir(ctx, nil)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) == 0 {
			break
		}
		for _, entry := range entries {
			seen[entry.Path]++
		}
	}
	if len(seen) != len(names) {
		t.Errorf("saw %d distinct entries, want %d: %v", len(seen), len(names), seen)
	}
	for _, name := range names {
		path := dir + "/" + name
		if seen[path] != 1 {
			t.Errorf("entry %q observed %d times, want exactly once", path, seen[path])
		}
	}
}

// TestFsHandleReadDirEmpty verifies an empty directory returns no entries for
// both the default and an explicit limit. Each case opens a fresh handle so
// the explicit-limit read does not run on an exhausted cursor.
func TestFsHandleReadDirEmpty(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-empty"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })

	cases := []struct {
		name  string
		limit *uint32
	}{
		{name: "default limit", limit: nil},
		{name: "explicit limit", limit: fsDirLimit(4)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handle, err := fs.OpenDir(ctx, dir)
			if err != nil {
				t.Fatalf("OpenDir: %v", err)
			}
			t.Cleanup(func() { _ = handle.Close() })

			entries, err := handle.ReadDir(ctx, tc.limit)
			if err != nil {
				t.Fatalf("ReadDir: %v", err)
			}
			if len(entries) != 0 {
				t.Errorf("ReadDir returned %d entries, want 0", len(entries))
			}
		})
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
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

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

// TestFsHandleDirMetadataUsesOpenDescriptorAfterRename verifies Stat and
// ReadDir stay anchored to the opened directory after a rename and replacement.
func TestFsHandleDirMetadataUsesOpenDescriptorAfterRename(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-handle-dir-rename"
	const moved = "/tmp/fs-handle-dir-rename-moved"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := fs.WriteString(ctx, dir+"/child.txt", "child"); err != nil {
		t.Fatalf("Write child: %v", err)
	}
	cleanupGuestPath(t, "old path after rename", func() error { return fs.Remove(ctx, dir) })
	cleanupGuestPath(t, "renamed directory", func() error { return fs.RemoveDir(ctx, moved) })

	handle, err := fs.OpenDir(ctx, dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	if err := fs.Rename(ctx, dir, moved); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := fs.WriteString(ctx, dir, "replacement"); err != nil {
		t.Fatalf("Write replacement: %v", err)
	}

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat after rename: %v", err)
	}
	if stat.Kind != microsandbox.FsEntryKindDirectory || !stat.IsDir {
		t.Fatalf("Stat after rename = %+v, want the original directory", stat)
	}

	var entries []microsandbox.FsEntry
	for {
		batch, err := handle.ReadDir(ctx, nil)
		if err != nil {
			t.Fatalf("ReadDir after rename: %v", err)
		}
		if len(batch) == 0 {
			break
		}
		entries = append(entries, batch...)
	}
	var child *microsandbox.FsEntry
	for i := range entries {
		if strings.HasSuffix(entries[i].Path, "/child.txt") {
			child = &entries[i]
			break
		}
	}
	if child == nil {
		t.Fatalf("original child missing from %#v", entries)
	}
	if child.Kind != microsandbox.FsEntryKindFile || child.Size != int64(len("child")) || child.Mode == 0 {
		t.Fatalf("child metadata = %+v, want file metadata through the directory descriptor", child)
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
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })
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

	// A nil limit uses the guest default, whose batch size is not assumed to
	// cover the whole directory, so accumulate until an exhausted batch.
	var entries []microsandbox.FsEntry
	for {
		batch, err := handle.ReadDir(ctx, nil)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(batch) == 0 {
			break
		}
		entries = append(entries, batch...)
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
	if fileEntry.UID != 0 || fileEntry.GID != 0 {
		t.Errorf("file ownership = %d:%d, want 0:0 for a root-owned file", fileEntry.UID, fileEntry.GID)
	}
	if fileEntry.ModTime.IsZero() || fileEntry.AccessTime.IsZero() {
		t.Errorf("file times = %v / %v; want guest timestamps", fileEntry.ModTime, fileEntry.AccessTime)
	}
	if linkEntry.Kind != microsandbox.FsEntryKindSymlink {
		t.Errorf("link kind = %q, want %q", linkEntry.Kind, microsandbox.FsEntryKindSymlink)
	}
}
