//go:build microsandbox_ffi_path

package microsandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// localTestHome allocates an isolated MSB_HOME for tests that open a local
// SQLite catalog (msb.db). Native Context and PersistentResource handles are
// released via Go finalizers (two GC cycles: PersistentResource then Context),
// after which sqlx's background SQLite worker threads close msb.db. On Windows,
// t.TempDir()'s immediate RemoveAll can race with that shutdown and fail with
// a sharing violation on db/msb.db.
func localTestHome(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "msb-volfs-home-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() {
		if runtime.GOOS != "windows" {
			if err := os.RemoveAll(dir); err != nil {
				t.Errorf("RemoveAll(%s): %v", dir, err)
			}
			return
		}
		deadline := time.Now().Add(5 * time.Second)
		var lastErr error
		for {
			runtime.GC()
			lastErr = os.RemoveAll(dir)
			if lastErr == nil || errors.Is(lastErr, os.ErrNotExist) {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("RemoveAll(%s): %v", dir, lastErr)
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	})
	return dir
}

// Sanity: legitimate paths still work end-to-end.
func TestVolumeFsHappyPath(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}

	if err := fs.Mkdir(ctx, "sub/dir"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := fs.WriteString(ctx, "sub/dir/file.txt", "hi"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := fs.ReadString(ctx, "sub/dir/file.txt")
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "hi" {
		t.Errorf("Read: got %q want %q", got, "hi")
	}

	ok, err := fs.Exists(ctx, "sub/dir/file.txt")
	if err != nil || !ok {
		t.Fatalf("Exists: got %v, %v", ok, err)
	}

	// Confirm the file actually lives under root.
	abs := filepath.Join(root, "sub", "dir", "file.txt")
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("expected file at %q: %v", abs, err)
	}
}

// Exercise the real native boundary: checking or cleaning a host path before
// os.ReadFile/os.WriteFile is insufficient when an intermediate entry is a link.
func TestVolumeFsConfinesLinksAndMissingPaths(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root, outside := t.TempDir(), t.TempDir()
	fs := &VolumeFs{root: root}
	sentinel := filepath.Join(outside, "sentinel")
	if err := os.WriteFile(sentinel, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"escape":   outside,
		"dangling": filepath.Join(outside, "new"),
	} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	for _, path := range []string{"escape/sentinel", "dangling/file", "missing/../../outside"} {
		for name, operation := range map[string]func() error{
			"read":       func() error { _, err := fs.Read(ctx, path); return err },
			"write":      func() error { return fs.Write(ctx, path, []byte("changed")) },
			"mkdir":      func() error { return fs.Mkdir(ctx, path) },
			"exists":     func() error { _, err := fs.Exists(ctx, path); return err },
			"remove":     func() error { return fs.Remove(ctx, path) },
			"remove all": func() error { return fs.RemoveAll(ctx, path) },
		} {
			t.Run(name+"/"+path, func(t *testing.T) {
				if err := operation(); !errors.Is(err, ErrPathEscape) {
					t.Fatalf("want ErrPathEscape, got %v", err)
				}
			})
		}
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "outside" {
		t.Fatalf("outside marker changed: %q, %v", data, err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 1 {
		t.Fatalf("outside directory changed: %v, %v", entries, err)
	}
	// A final symlink is safe to unlink: removing it must preserve its target.
	if err := fs.RemoveAll(ctx, "escape"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("RemoveAll followed the final link: %v", err)
	}
}

func TestVolumeFsPreservesGoFilesystemSemantics(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}
	if err := fs.WriteString(ctx, "missing/file", "data"); !os.IsNotExist(err) {
		t.Fatalf("Write must retain missing-parent error, got %v", err)
	}
	if err := fs.Mkdir(ctx, "nested/empty"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Remove(ctx, "nested/empty"); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteString(ctx, "nested/file", "inside"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Remove(ctx, "nested"); err == nil {
		t.Fatal("Remove must not remove a nonempty directory")
	}
	if err := os.Symlink("nested", filepath.Join(root, "relative")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(filepath.Join(root, "nested"), filepath.Join(root, "absolute")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"relative/file", "absolute/file", "nested/../nested/file"} {
		if got, err := fs.ReadString(ctx, path); err != nil || got != "inside" {
			t.Fatalf("%s: %q, %v", path, got, err)
		}
	}
	if err := fs.RemoveAll(ctx, "nested/file"); err != nil {
		t.Fatal(err)
	}
	if err := fs.RemoveAll(ctx, "missing"); err != nil {
		t.Fatal(err)
	}
	if err := fs.RemoveAll(ctx, "nested"); err != nil {
		t.Fatal(err)
	}
	if exists, err := fs.Exists(ctx, "nested"); err != nil || exists {
		t.Fatalf("Exists = %v, %v", exists, err)
	}
}

func TestVolumeFsKeepsRetainedRoot(t *testing.T) {
	setupNative(t)
	root := t.TempDir()
	fs := &VolumeFs{root: root, target: "same-name"}
	// An unrelated active home must never rebind this previously returned handle.
	t.Setenv("MSB_HOME", t.TempDir())
	if err := fs.WriteString(context.Background(), "marker", "original"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "marker")); err != nil || string(data) != "original" {
		t.Fatalf("retained root lost: %q, %v", data, err)
	}
}

// Crossing the native JSON boundary must not add a one-megabyte read limit.
func TestVolumeFsReadsLargeFiles(t *testing.T) {
	setupNative(t)
	fs := &VolumeFs{root: t.TempDir()}
	want := bytes.Repeat([]byte("volume-data"), 200000)
	if err := fs.Write(context.Background(), "large", want); err != nil {
		t.Fatal(err)
	}
	got, err := fs.Read(context.Background(), "large")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("large read: %d bytes, %v", len(got), err)
	}
}

func TestVolumeFsRelocatedRoot(t *testing.T) {
	setupNative(t)
	parent, moved := t.TempDir(), t.TempDir()
	root := filepath.Join(parent, "volume")
	if err := os.Symlink(moved, root); err != nil {
		t.Skip(err)
	}
	fs := &VolumeFs{root: root}
	ctx := context.Background()
	if err := fs.WriteString(ctx, "marker", "inside"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(moved, "marker")); err != nil || string(data) != "inside" {
		t.Fatalf("relocated root: %q, %v", data, err)
	}
	// Go's historical RemoveAll unlinks a root link rather than its target.
	if err := fs.RemoveAll(ctx, "."); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatalf("root link remains: %v", err)
	}
	if _, err := os.Stat(filepath.Join(moved, "marker")); err != nil {
		t.Fatal(err)
	}
}

func TestVolumeFsRemovesDirectoryLinks(t *testing.T) {
	setupNative(t)
	for _, recursive := range []bool{false, true} {
		for _, dangling := range []bool{false, true} {
			root, outside := t.TempDir(), t.TempDir()
			target := filepath.Join(outside, "target")
			if err := os.Mkdir(target, 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(root, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			// Create the link while the directory exists so Windows records its
			// directory type, then remove the target to exercise dangling cleanup.
			if dangling {
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(target, "sentinel"), []byte("outside"), 0o644); err != nil {
				t.Fatal(err)
			}
			fs := &VolumeFs{root: root}
			var err error
			if recursive {
				err = fs.RemoveAll(context.Background(), "link")
			} else {
				err = fs.Remove(context.Background(), "link")
			}
			if err != nil {
				t.Fatalf("remove directory link (recursive=%v, dangling=%v): %v", recursive, dangling, err)
			}
			if _, err := os.Lstat(link); !os.IsNotExist(err) {
				t.Fatalf("link remains: %v", err)
			}
			if !dangling {
				if data, err := os.ReadFile(filepath.Join(target, "sentinel")); err != nil || string(data) != "outside" {
					t.Fatalf("link target changed: %q, %v", data, err)
				}
			}
		}
	}
}

func TestVolumeFsRemoveAllRoot(t *testing.T) {
	setupNative(t)
	for _, path := range []string{"", ".", "nested/.."} {
		t.Run(path, func(t *testing.T) {
			parent, outside := t.TempDir(), t.TempDir()
			root := filepath.Join(parent, "volume")
			if err := os.MkdirAll(filepath.Join(root, "nested"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(outside, "sentinel"), []byte("outside"), 0o644); err != nil {
				t.Fatal(err)
			}
			// A descendant link must be removed without traversing its target.
			if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
				t.Logf("symlink unavailable: %v", err)
			}
			fs := &VolumeFs{root: root}
			if err := fs.RemoveAll(context.Background(), path); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(root); !os.IsNotExist(err) {
				t.Fatalf("root remains: %v", err)
			}
			if data, err := os.ReadFile(filepath.Join(outside, "sentinel")); err != nil || string(data) != "outside" {
				t.Fatalf("outside changed: %q, %v", data, err)
			}
			if err := fs.RemoveAll(context.Background(), "."); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestVolumeFsRejectsAmbiguousParentAfterLink(t *testing.T) {
	setupNative(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{"config": "A", "nested/config": "B"} {
		if err := os.WriteFile(filepath.Join(root, path), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("nested/deep", filepath.Join(root, "link")); err != nil {
		t.Skip(err)
	}
	fs := &VolumeFs{root: root}
	ctx := context.Background()
	for name, op := range map[string]func() error{
		"write":  func() error { return fs.WriteString(ctx, "link/../config", "changed") },
		"read":   func() error { _, err := fs.Read(ctx, "link/../config"); return err },
		"remove": func() error { return fs.RemoveAll(ctx, "link/../config") },
	} {
		t.Run(name, func(t *testing.T) {
			if err := op(); err == nil {
				t.Fatal("ambiguous operation succeeded")
			}
		})
	}
	for path, data := range map[string]string{"config": "A", "nested/config": "B", "nested/../config": "A", "missing/../config": "A"} {
		if got, err := fs.ReadString(ctx, path); err != nil || got != data {
			t.Fatalf("%s: %q, %v", path, got, err)
		}
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(alias, "config"), filepath.Join(root, "alternate")); err != nil {
		t.Fatal(err)
	}
	if got, err := fs.ReadString(ctx, "alternate"); err != nil || got != "A" {
		t.Fatalf("alternate link: %q, %v", got, err)
	}
}

func TestVolumeFsListStatCopyRenameNative(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}

	if err := fs.Mkdir(ctx, "dir"); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteString(ctx, "dir/file.txt", "hello"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir(ctx, "empty"); err != nil {
		t.Fatal(err)
	}
	hasSymlink := os.Symlink("file.txt", filepath.Join(root, "dir", "link")) == nil

	entries, err := fs.List(ctx, "empty")
	if err != nil {
		t.Fatalf("List(empty): %v", err)
	}
	if entries == nil {
		t.Fatal("List(empty) returned a nil slice")
	}
	if len(entries) != 0 {
		t.Fatalf("List(empty) = %d entries, want 0", len(entries))
	}

	entries, err = fs.List(ctx, "dir")
	if err != nil {
		t.Fatalf("List(dir): %v", err)
	}
	byPath := make(map[string]FsEntry, len(entries))
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	file, ok := byPath["/dir/file.txt"]
	if !ok {
		t.Fatalf("List(dir) missing /dir/file.txt: %+v", entries)
	}
	if file.Kind != FsEntryKindFile || file.Size != 5 || file.Mode == 0 || file.ModTime.IsZero() {
		t.Fatalf("file entry metadata = %+v", file)
	}
	if hasSymlink {
		link, ok := byPath["/dir/link"]
		if !ok {
			t.Fatalf("List(dir) missing /dir/link: %+v", entries)
		}
		if link.Kind != FsEntryKindSymlink {
			t.Fatalf("link entry kind = %v, want symlink", link.Kind)
		}
	}

	stat, err := fs.Stat(ctx, "dir/file.txt")
	if err != nil {
		t.Fatalf("Stat(file): %v", err)
	}
	if stat.Path != "dir/file.txt" || stat.Kind != FsEntryKindFile || stat.Size != 5 || stat.IsDir || stat.Readonly || stat.ModTime.IsZero() {
		t.Fatalf("file stat = %+v", stat)
	}
	dirStat, err := fs.Stat(ctx, "dir")
	if err != nil {
		t.Fatalf("Stat(dir): %v", err)
	}
	if dirStat.Path != "dir" || dirStat.Kind != FsEntryKindDirectory || !dirStat.IsDir {
		t.Fatalf("dir stat = %+v", dirStat)
	}
	if hasSymlink {
		linkStat, err := fs.Stat(ctx, "dir/link")
		if err != nil {
			t.Fatalf("Stat(link): %v", err)
		}
		if linkStat.Kind != FsEntryKindSymlink || linkStat.IsDir {
			t.Fatalf("link stat = %+v", linkStat)
		}
	}
	if _, err := fs.Stat(ctx, "missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat(missing) = %v, want not exist", err)
	}

	if err := fs.WriteString(ctx, "source.txt", "first"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Copy(ctx, "source.txt", "nested/deep/dest.txt"); err != nil {
		t.Fatalf("Copy create parents: %v", err)
	}
	if got, err := fs.ReadString(ctx, "nested/deep/dest.txt"); err != nil || got != "first" {
		t.Fatalf("copied content = %q, %v", got, err)
	}
	if err := fs.WriteString(ctx, "source.txt", "second"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Copy(ctx, "source.txt", "nested/deep/dest.txt"); err != nil {
		t.Fatalf("Copy overwrite: %v", err)
	}
	if got, err := fs.ReadString(ctx, "nested/deep/dest.txt"); err != nil || got != "second" {
		t.Fatalf("overwritten content = %q, %v", got, err)
	}
	if err := fs.Copy(ctx, "dir", "copied-dir"); err == nil {
		t.Fatal("Copy of a directory succeeded")
	}
	if exists, err := fs.Exists(ctx, "copied-dir"); err != nil || exists {
		t.Fatalf("failed directory copy created destination: %v, %v", exists, err)
	}
	if stat, err := fs.Stat(ctx, "dir"); err != nil || !stat.IsDir {
		t.Fatalf("failed directory copy changed source dir: %+v, %v", stat, err)
	}
	if got, err := fs.ReadString(ctx, "dir/file.txt"); err != nil || got != "hello" {
		t.Fatalf("failed directory copy changed source content: %q, %v", got, err)
	}
	if err := fs.Copy(ctx, "missing.txt", "dest-missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Copy(missing) = %v, want not exist", err)
	} else {
		var pathErr *os.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != "missing.txt" {
			t.Fatalf("Copy(missing) path error = %+v, want path missing.txt", pathErr)
		}
	}

	if err := fs.Rename(ctx, "nested/deep/dest.txt", "moved/renamed.txt"); err != nil {
		t.Fatalf("Rename file: %v", err)
	}
	if exists, err := fs.Exists(ctx, "nested/deep/dest.txt"); err != nil || exists {
		t.Fatalf("renamed source still exists: %v, %v", exists, err)
	}
	if got, err := fs.ReadString(ctx, "moved/renamed.txt"); err != nil || got != "second" {
		t.Fatalf("renamed content = %q, %v", got, err)
	}
	if err := fs.Rename(ctx, "empty", "moved/empty-moved"); err != nil {
		t.Fatalf("Rename directory: %v", err)
	}
	if exists, err := fs.Exists(ctx, "moved/empty-moved"); err != nil || !exists {
		t.Fatalf("renamed directory missing: %v, %v", exists, err)
	}
	if err := fs.Rename(ctx, ".", "root-copy"); err == nil {
		t.Fatal("Rename moved the volume root")
	}
	if err := fs.Rename(ctx, "moved/renamed.txt", "."); err == nil {
		t.Fatal("Rename targeted the volume root")
	}
	if got, err := fs.ReadString(ctx, "moved/renamed.txt"); err != nil || got != "second" {
		t.Fatalf("failed root rename changed source: %q, %v", got, err)
	}
	if err := fs.Rename(ctx, "missing.txt", "other.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rename(missing) = %v, want not exist", err)
	} else {
		var pathErr *os.PathError
		if !errors.As(err, &pathErr) || pathErr.Path != "missing.txt" {
			t.Fatalf("Rename(missing) path error = %+v, want path missing.txt", pathErr)
		}
	}

	if err := fs.Mkdir(ctx, "café"); err != nil {
		t.Fatalf("Mkdir UTF-8 path: %v", err)
	}
	if err := fs.WriteString(ctx, "café/文件.txt", "utf8"); err != nil {
		t.Fatalf("Write UTF-8 path: %v", err)
	}
	if err := fs.Copy(ctx, "café/文件.txt", "naïve/日本語.txt"); err != nil {
		t.Fatalf("Copy UTF-8 path: %v", err)
	}
	if got, err := fs.ReadString(ctx, "naïve/日本語.txt"); err != nil || got != "utf8" {
		t.Fatalf("UTF-8 copy = %q, %v", got, err)
	}
	if stat, err := fs.Stat(ctx, "café/文件.txt"); err != nil || stat.Path != "café/文件.txt" {
		t.Fatalf("Stat UTF-8 path = %+v, %v", stat, err)
	}
	if entries, err := fs.List(ctx, "café"); err != nil || len(entries) != 1 || entries[0].Path != "/café/文件.txt" {
		t.Fatalf("List UTF-8 path = %+v, %v", entries, err)
	}
	if err := fs.Rename(ctx, "naïve/日本語.txt", "résumé/新しい.txt"); err != nil {
		t.Fatalf("Rename UTF-8 path: %v", err)
	}
	if got, err := fs.ReadString(ctx, "résumé/新しい.txt"); err != nil || got != "utf8" {
		t.Fatalf("UTF-8 rename = %q, %v", got, err)
	}
}

func TestVolumeFsListStatOwnedLarge(t *testing.T) {
	setupNative(t)
	root := t.TempDir()
	name := strings.Repeat("a", 200)
	const count = 4000
	for i := 0; i < count; i++ {
		path := filepath.Join(root, fmt.Sprintf("%s-%05d", name, i))
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fs := &VolumeFs{root: root}
	entries, err := fs.List(context.Background(), ".")
	if err != nil {
		t.Fatalf("List large: %v", err)
	}
	if len(entries) != count {
		t.Fatalf("List large returned %d entries, want %d", len(entries), count)
	}
	if entries[0].Kind != FsEntryKindFile {
		t.Fatalf("large list entry metadata = %+v", entries[0])
	}
}

func TestVolumeFsCopyRenameValidateBothPaths(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	base := t.TempDir()
	root := filepath.Join(base, "volume")
	if err := os.MkdirAll(filepath.Join(root, "nested", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		"source.txt":    "source",
		"config":        "A",
		"nested/config": "B",
		"blocker":       "not a directory",
	} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("nested/deep", filepath.Join(root, "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	before := snapshotVolumeTree(t, root)
	fs := &VolumeFs{root: root}
	absolute := filepath.Join(t.TempDir(), "absolute.txt")
	for name, operation := range map[string]func() error{
		"copy source escape": func() error { return fs.Copy(ctx, "../escape.txt", "source.txt") },
		"copy dest escape":   func() error { return fs.Copy(ctx, "source.txt", "../escape.txt") },
		"rename source escape": func() error {
			return fs.Rename(ctx, "../escape.txt", "source.txt")
		},
		"rename dest escape": func() error { return fs.Rename(ctx, "source.txt", "../escape.txt") },
		"copy absolute destination": func() error {
			return fs.Copy(ctx, "source.txt", absolute)
		},
		"rename absolute source": func() error {
			return fs.Rename(ctx, absolute, "source.txt")
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := operation(); !errors.Is(err, ErrPathEscape) {
				t.Fatalf("want ErrPathEscape, got %v", err)
			}
		})
	}
	for name, operation := range map[string]func() error{
		"copy ambiguous destination": func() error {
			return fs.Copy(ctx, "source.txt", "link/../config")
		},
		"rename ambiguous destination": func() error {
			return fs.Rename(ctx, "source.txt", "link/../config")
		},
		"copy ambiguous source": func() error {
			return fs.Copy(ctx, "link/../config", "dest.txt")
		},
		"rename ambiguous source": func() error {
			return fs.Rename(ctx, "link/../config", "dest.txt")
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := operation(); !IsKind(err, ErrInvalidConfig) {
				t.Fatalf("want ErrInvalidConfig, got %v", err)
			}
		})
	}
	pathErrorCases := []struct {
		name      string
		operation func() error
		wantPath  string
		wantErr   error
	}{
		{
			name:      "copy missing source",
			operation: func() error { return fs.Copy(ctx, "missing-source.txt", "dest.txt") },
			wantPath:  "missing-source.txt",
			wantErr:   os.ErrNotExist,
		},
		{
			name:      "rename missing source",
			operation: func() error { return fs.Rename(ctx, "missing-source.txt", "dest.txt") },
			wantPath:  "missing-source.txt",
			wantErr:   os.ErrNotExist,
		},
		{
			name:      "copy destination parent not directory",
			operation: func() error { return fs.Copy(ctx, "source.txt", "blocker/child.txt") },
			wantPath:  "blocker/child.txt",
			wantErr:   syscall.ENOTDIR,
		},
		{
			name:      "rename destination parent not directory",
			operation: func() error { return fs.Rename(ctx, "source.txt", "blocker/child.txt") },
			wantPath:  "blocker/child.txt",
			wantErr:   os.ErrExist,
		},
	}
	for _, tc := range pathErrorCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.operation()
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) {
				t.Fatalf("want *os.PathError, got %T %v", err, err)
			}
			if pathErr.Path != tc.wantPath {
				t.Fatalf("Path = %q, want %q (err: %v)", pathErr.Path, tc.wantPath, err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
	if after := snapshotVolumeTree(t, root); after != before {
		t.Fatalf("failed copy/rename mutated root:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 1 {
		t.Fatalf("failed copy/rename escaped root: %v, %v", entries, err)
	}
	if _, err := os.Stat(absolute); !os.IsNotExist(err) {
		t.Fatalf("failed copy/rename created absolute destination: %v", err)
	}
}

func TestVolumeFsRetainedCopyRenamePathError(t *testing.T) {
	setupNative(t)
	selected, err := NewLocalContext(LocalOptions{Home: localTestHome(t)})
	if err != nil {
		t.Fatalf("NewLocalContext: %v", err)
	}
	ctx := context.Background()
	volume, err := selected.Volumes().Create(ctx, "retained-paths")
	if err != nil {
		t.Fatalf("Create volume: %v", err)
	}
	fs := volume.FS()
	if err := fs.WriteString(ctx, "source.txt", "source"); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteString(ctx, "blocker", "not a directory"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		operation func() error
		wantPath  string
	}{
		{"copy missing source", func() error { return fs.Copy(ctx, "missing.txt", "dest.txt") }, "missing.txt"},
		{"rename missing source", func() error { return fs.Rename(ctx, "missing.txt", "dest.txt") }, "missing.txt"},
		{"copy destination parent", func() error { return fs.Copy(ctx, "source.txt", "blocker/child.txt") }, "blocker/child.txt"},
		{"rename destination parent", func() error { return fs.Rename(ctx, "source.txt", "blocker/child.txt") }, "blocker/child.txt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.operation()
			var pathErr *os.PathError
			if !errors.As(err, &pathErr) {
				t.Fatalf("want *os.PathError, got %T %v", err, err)
			}
			if pathErr.Path != tc.wantPath {
				t.Fatalf("Path = %q, want %q (err: %v)", pathErr.Path, tc.wantPath, err)
			}
		})
	}
}

func TestVolumeFsRetainedListStat(t *testing.T) {
	setupNative(t)
	selected, err := NewLocalContext(LocalOptions{Home: localTestHome(t)})
	if err != nil {
		t.Fatalf("NewLocalContext: %v", err)
	}
	ctx := context.Background()
	volume, err := selected.Volumes().Create(ctx, "retained-metadata")
	if err != nil {
		t.Fatalf("Create volume: %v", err)
	}
	fs := volume.FS()
	if err := fs.Mkdir(ctx, "dir/sub"); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteString(ctx, "dir/file.txt", "hello"); err != nil {
		t.Fatal(err)
	}

	entries, err := fs.List(ctx, "dir")
	if err != nil {
		t.Fatalf("List(dir): %v", err)
	}
	byPath := make(map[string]FsEntry, len(entries))
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	sub, ok := byPath["/dir/sub"]
	if !ok {
		t.Fatalf("List(dir) missing /dir/sub: %+v", entries)
	}
	if sub.Kind != FsEntryKindDirectory || sub.Mode == 0 || sub.ModTime.IsZero() {
		t.Fatalf("subdirectory entry metadata = %+v", sub)
	}
	file, ok := byPath["/dir/file.txt"]
	if !ok {
		t.Fatalf("List(dir) missing /dir/file.txt: %+v", entries)
	}
	if file.Kind != FsEntryKindFile || file.Size != 5 || file.Mode == 0 || file.ModTime.IsZero() {
		t.Fatalf("file entry metadata = %+v", file)
	}

	stat, err := fs.Stat(ctx, "dir/sub")
	if err != nil {
		t.Fatalf("Stat(dir/sub): %v", err)
	}
	if stat.Path != "dir/sub" || stat.Kind != FsEntryKindDirectory || !stat.IsDir {
		t.Fatalf("subdirectory stat = %+v", stat)
	}
}

type volumeFailWriter struct {
	remaining int
	err       error
}

func (w *volumeFailWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, w.err
	}
	n := len(p)
	if n > w.remaining {
		n = w.remaining
	}
	w.remaining -= n
	if n < len(p) {
		return n, w.err
	}
	return n, nil
}

func TestVolumeFsStreamRoundTrip(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}
	data := bytes.Repeat([]byte("volume-stream-payload-"), 8000)

	sink, err := fs.WriteStream(ctx, "nested/large.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	for offset := 0; offset < len(data); offset += 8192 {
		end := offset + 8192
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		n, err := sink.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Write(%d) = %d, %v", len(chunk), n, err)
		}
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("write Close: %v", err)
	}

	stream, err := fs.ReadStream(ctx, "nested/large.bin")
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	var got []byte
	for {
		chunk, err := stream.Recv(ctx)
		if err != nil {
			t.Fatalf("Recv: %v", err)
		}
		if chunk == nil {
			break
		}
		if len(chunk) > 64*1024 {
			t.Fatalf("local chunk = %d bytes, want <= 64 KiB", len(chunk))
		}
		got = append(got, chunk...)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("read Close: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("round-trip bytes = %d, want %d", len(got), len(data))
	}

	stream, err = fs.ReadStream(ctx, "nested/large.bin")
	if err != nil {
		t.Fatalf("ReadStream for CopyTo: %v", err)
	}
	var copied bytes.Buffer
	if n, err := stream.CopyTo(ctx, &copied); err != nil || n != int64(len(data)) {
		t.Fatalf("CopyTo = %d, %v; want %d", n, err, len(data))
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("CopyTo read Close: %v", err)
	}
	if !bytes.Equal(copied.Bytes(), data) {
		t.Fatalf("CopyTo bytes = %d, want %d", copied.Len(), len(data))
	}

	stream, err = fs.ReadStream(ctx, "nested/large.bin")
	if err != nil {
		t.Fatalf("ReadStream for WriteTo: %v", err)
	}
	var written bytes.Buffer
	if n, err := stream.WriteTo(&written); err != nil || n != int64(len(data)) {
		t.Fatalf("WriteTo = %d, %v; want %d", n, err, len(data))
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("WriteTo read Close: %v", err)
	}
	if !bytes.Equal(written.Bytes(), data) {
		t.Fatalf("WriteTo bytes = %d, want %d", written.Len(), len(data))
	}

	failErr := errors.New("writer failed")
	stream, err = fs.ReadStream(ctx, "nested/large.bin")
	if err != nil {
		t.Fatalf("ReadStream for partial CopyTo: %v", err)
	}
	writer := &volumeFailWriter{remaining: 64 * 1024, err: failErr}
	if n, err := stream.CopyTo(ctx, writer); n != 64*1024 || !errors.Is(err, failErr) {
		t.Fatalf("partial CopyTo = %d, %v; want %d, %v", n, err, 64*1024, failErr)
	}
	if chunk, err := stream.Recv(ctx); err != nil || chunk == nil {
		t.Fatalf("Recv after partial CopyTo = %x, %v; want next chunk", len(chunk), err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("partial CopyTo Close: %v", err)
	}
}

func TestVolumeFsStreamRejectsAmbiguousParentAfterLink(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	run := func(t *testing.T, fs *VolumeFs) {
		root := fs.Root()
		if err := os.MkdirAll(filepath.Join(root, "nested", "deep"), 0o755); err != nil {
			t.Fatal(err)
		}
		for path, data := range map[string]string{"config": "A", "nested/config": "B"} {
			if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(path)), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("nested/deep", filepath.Join(root, "link")); err != nil {
			t.Skip(err)
		}
		before := snapshotVolumeTree(t, root)
		if sink, err := fs.WriteStream(ctx, "link/../config"); err == nil {
			sink.Close(ctx)
			t.Fatal("ambiguous WriteStream succeeded")
		} else if !IsKind(err, ErrInvalidConfig) {
			t.Fatalf("ambiguous WriteStream = %v, want ErrInvalidConfig", err)
		}
		if stream, err := fs.ReadStream(ctx, "link/../config"); err == nil {
			stream.Close()
			t.Fatal("ambiguous ReadStream succeeded")
		} else if !IsKind(err, ErrInvalidConfig) {
			t.Fatalf("ambiguous ReadStream = %v, want ErrInvalidConfig", err)
		}
		if after := snapshotVolumeTree(t, root); after != before {
			t.Fatalf("ambiguous stream open mutated root:\nbefore:\n%s\nafter:\n%s", before, after)
		}
		if got, err := os.ReadFile(filepath.Join(root, "nested", "config")); err != nil || string(got) != "B" {
			t.Fatalf("nested/config = %q, %v; want B", got, err)
		}

		sink, err := fs.WriteStream(ctx, "nested/../nested/file")
		if err != nil {
			t.Fatalf("unambiguous WriteStream: %v", err)
		}
		if n, err := sink.Write([]byte("clear")); err != nil || n != len("clear") {
			t.Fatalf("Write = %d, %v", n, err)
		}
		if err := sink.Close(ctx); err != nil {
			t.Fatalf("WriteStream Close: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(root, "nested", "file")); err != nil || string(got) != "clear" {
			t.Fatalf("nested/file = %q, %v; want clear", got, err)
		}
		stream, err := fs.ReadStream(ctx, "nested/../nested/file")
		if err != nil {
			t.Fatalf("unambiguous ReadStream: %v", err)
		}
		chunk, err := stream.Recv(ctx)
		if err != nil || string(chunk) != "clear" {
			t.Fatalf("ReadStream chunk = %q, %v; want clear", chunk, err)
		}
		if err := stream.Close(); err != nil {
			t.Fatalf("ReadStream Close: %v", err)
		}
	}

	t.Run("bare root", func(t *testing.T) {
		run(t, &VolumeFs{root: t.TempDir()})
	})
	t.Run("retained local volume", func(t *testing.T) {
		selected, err := NewLocalContext(LocalOptions{Home: localTestHome(t)})
		if err != nil {
			t.Fatalf("NewLocalContext: %v", err)
		}
		volume, err := selected.Volumes().Create(ctx, "stream-ambiguous")
		if err != nil {
			t.Fatalf("Create volume: %v", err)
		}
		run(t, volume.FS())
	})
}

func TestVolumeFsStreamCloseSemantics(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}
	if err := os.WriteFile(filepath.Join(root, "read.txt"), []byte("stream-close"), 0o644); err != nil {
		t.Fatal(err)
	}

	stream, err := fs.ReadStream(ctx, "read.txt")
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("first read Close: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("second read Close: %v", err)
	}
	if _, err := stream.Recv(ctx); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Recv after Close = %v, want ErrInvalidHandle", err)
	}

	large := bytes.Repeat([]byte("early-close-"), 10000)
	if err := os.WriteFile(filepath.Join(root, "large.bin"), large, 0o644); err != nil {
		t.Fatal(err)
	}
	stream, err = fs.ReadStream(ctx, "large.bin")
	if err != nil {
		t.Fatalf("ReadStream large: %v", err)
	}
	if chunk, err := stream.Recv(ctx); err != nil || len(chunk) != 64*1024 {
		t.Fatalf("first large Recv = %d, %v", len(chunk), err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("early read Close: %v", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("second early read Close: %v", err)
	}
	if _, err := stream.Recv(ctx); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Recv after early Close = %v, want ErrInvalidHandle", err)
	}

	sink, err := fs.WriteStream(ctx, "visible.txt")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	if n, err := sink.Write([]byte("visible-before-close")); err != nil || n != len("visible-before-close") {
		t.Fatalf("Write = %d, %v", n, err)
	}
	visible, err := os.ReadFile(filepath.Join(root, "visible.txt"))
	if err != nil {
		t.Fatalf("read local file before close: %v", err)
	}
	if string(visible) != "visible-before-close" {
		t.Fatalf("local data before close = %q", visible)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("first write Close: %v", err)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("second write Close: %v", err)
	}
	if _, err := sink.Write([]byte("late")); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Write after Close = %v, want ErrInvalidHandle", err)
	}
	if err := sink.WriteCtx(ctx, []byte("late")); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("WriteCtx after Close = %v, want ErrInvalidHandle", err)
	}
}

func TestVolumeFsWriteStreamCreatesParentsAndTruncates(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}

	sink, err := fs.WriteStream(ctx, "nested/deep/created.txt")
	if err != nil {
		t.Fatalf("WriteStream missing parents: %v", err)
	}
	if n, err := sink.Write([]byte("created")); err != nil || n != len("created") {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "nested", "deep", "created.txt")); err != nil || string(got) != "created" {
		t.Fatalf("created file = %q, %v", got, err)
	}

	existing := filepath.Join(root, "existing.txt")
	if err := os.WriteFile(existing, []byte("longer existing content"), 0o644); err != nil {
		t.Fatal(err)
	}
	sink, err = fs.WriteStream(ctx, "existing.txt")
	if err != nil {
		t.Fatalf("WriteStream existing: %v", err)
	}
	if n, err := sink.Write([]byte("short")); err != nil || n != len("short") {
		t.Fatalf("Write short = %d, %v", n, err)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close existing: %v", err)
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "short" {
		t.Fatalf("truncated file = %q, %v", got, err)
	}

	if err := os.WriteFile(existing, []byte("truncate on open"), 0o644); err != nil {
		t.Fatal(err)
	}
	sink, err = fs.WriteStream(ctx, "existing.txt")
	if err != nil {
		t.Fatalf("WriteStream truncate on open: %v", err)
	}
	if err := sink.Close(ctx); err != nil {
		t.Fatalf("Close truncate on open: %v", err)
	}
	if got, err := os.ReadFile(existing); err != nil || len(got) != 0 {
		t.Fatalf("file after open truncation = %q, %v", got, err)
	}
}

func TestVolumeFsStreamPathEscape(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "missing-root")
	fs := &VolumeFs{root: root}
	absolute := filepath.Join(t.TempDir(), "absolute.txt")
	for _, path := range []string{absolute, "/absolute", "../escape.txt", "missing/../../outside"} {
		t.Run(path, func(t *testing.T) {
			if stream, err := fs.ReadStream(ctx, path); !errors.Is(err, ErrPathEscape) {
				if stream != nil {
					stream.Close()
				}
				t.Fatalf("ReadStream(%q) = %v, want ErrPathEscape", path, err)
			}
			if sink, err := fs.WriteStream(ctx, path); !errors.Is(err, ErrPathEscape) {
				if sink != nil {
					sink.Close(ctx)
				}
				t.Fatalf("WriteStream(%q) = %v, want ErrPathEscape", path, err)
			}
		})
	}
	if _, err := os.Stat(filepath.Dir(root)); err != nil {
		t.Fatalf("missing root parent changed: %v", err)
	}
}

func TestVolumeFsReadStreamMissingPath(t *testing.T) {
	setupNative(t)
	fs := &VolumeFs{root: t.TempDir()}
	_, err := fs.ReadStream(context.Background(), "missing.txt")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadStream missing = %v, want not exist", err)
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		t.Fatalf("ReadStream missing error = %T, want *os.PathError", err)
	}
	if pathErr.Path != "missing.txt" {
		t.Fatalf("ReadStream missing path = %q, want missing.txt", pathErr.Path)
	}
}

func snapshotVolumeTree(t *testing.T, root string) string {
	t.Helper()
	var out strings.Builder
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			fmt.Fprintf(&out, "link:%s:%s\n", rel, target)
			return nil
		}
		if entry.IsDir() {
			fmt.Fprintf(&out, "dir:%s\n", rel)
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "file:%s:%s\n", rel, data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestCloudVolumeFsRouting(t *testing.T) {
	setupNative(t)
	const (
		originalID         = "11111111-1111-1111-1111-111111111111"
		replacementID      = "22222222-2222-2222-2222-222222222222"
		cloudStreamContent = "cloud-stream-content"
		cloudWriteContent  = "cloud-stream-write"
	)
	writeBodyReceived := make(chan struct{}, 1)
	releaseWriteResponse := make(chan struct{})
	var releaseOnce sync.Once
	releaseWrite := func() { releaseOnce.Do(func() { close(releaseWriteResponse) }) }
	defer releaseWrite()
	type recordedRequest struct {
		method        string
		path          string
		authorization string
		filePath      string
		contentType   string
		body          string
	}
	var mu sync.Mutex
	lookupID := originalID
	requests := []recordedRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		mu.Lock()
		currentID := lookupID
		requests = append(requests, recordedRequest{
			method:        r.Method,
			path:          r.URL.Path,
			authorization: r.Header.Get("Authorization"),
			filePath:      r.Header.Get("x-msb-file-path"),
			contentType:   r.Header.Get("Content-Type"),
			body:          string(body),
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         currentID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/files"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entries": []map[string]any{{
					"path":        "listed.txt",
					"kind":        "file",
					"size":        12,
					"mode":        0o644,
					"uid":         1000,
					"gid":         1001,
					"readonly":    false,
					"accessed_at": "2026-01-01T00:00:00Z",
					"modified_at": "2026-01-02T00:00:00Z",
				}},
			})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/files/stat"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"metadata": map[string]any{
					"path":        "target.txt",
					"kind":        "file",
					"size":        7,
					"mode":        0o600,
					"uid":         42,
					"gid":         43,
					"readonly":    true,
					"accessed_at": "2026-01-03T00:00:00Z",
					"modified_at": "2026-01-04T00:00:00Z",
					"created_at":  "2026-01-05T00:00:00Z",
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/files/copy"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/files/rename"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/files/content"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(cloudStreamContent))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/files/content"):
			select {
			case writeBodyReceived <- struct{}{}:
			default:
			}
			select {
			case <-releaseWriteResponse:
			case <-r.Context().Done():
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	fs := volume.FS()

	mu.Lock()
	lookupID = replacementID
	mu.Unlock()
	if _, err := remote.Volumes().Get(ctx, "vol"); err != nil {
		t.Fatalf("Get replacement volume: %v", err)
	}

	entries, err := fs.List(ctx, ".")
	if err != nil {
		t.Fatalf("cloud List: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("cloud List returned %d entries", len(entries))
	}
	entry := entries[0]
	if entry.Path != "listed.txt" || entry.Kind != FsEntryKindFile || entry.Size != 12 || entry.Mode != 0o644 || entry.UID != 1000 || entry.GID != 1001 {
		t.Fatalf("cloud list entry = %+v", entry)
	}
	if !entry.AccessTime.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || !entry.ModTime.Equal(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("cloud list times = %v, %v", entry.AccessTime, entry.ModTime)
	}

	stat, err := fs.Stat(ctx, "target.txt")
	if err != nil {
		t.Fatalf("cloud Stat: %v", err)
	}
	if stat.Path != "target.txt" || stat.Kind != FsEntryKindFile || stat.Size != 7 || stat.Mode != 0o600 || stat.UID != 42 || stat.GID != 43 || !stat.Readonly || stat.IsDir {
		t.Fatalf("cloud stat = %+v", stat)
	}
	if !stat.AccessTime.Equal(time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)) ||
		!stat.ModTime.Equal(time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)) ||
		!stat.CreateTime.Equal(time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("cloud stat times = %v, %v, %v", stat.AccessTime, stat.ModTime, stat.CreateTime)
	}

	if err := fs.Copy(ctx, "from.txt", "to.txt"); err != nil {
		t.Fatalf("cloud Copy: %v", err)
	}
	if err := fs.Rename(ctx, "from.txt", "to.txt"); err != nil {
		t.Fatalf("cloud Rename: %v", err)
	}

	readStream, err := fs.ReadStream(ctx, "streamed-read.bin")
	if err != nil {
		t.Fatalf("cloud ReadStream: %v", err)
	}
	var streamedRead []byte
	for {
		chunk, err := readStream.Recv(ctx)
		if err != nil {
			t.Fatalf("cloud stream Recv: %v", err)
		}
		if chunk == nil {
			break
		}
		streamedRead = append(streamedRead, chunk...)
	}
	if err := readStream.Close(); err != nil {
		t.Fatalf("cloud read Close: %v", err)
	}
	if string(streamedRead) != cloudStreamContent {
		t.Fatalf("cloud stream content = %q, want %q", streamedRead, cloudStreamContent)
	}

	writeStream, err := fs.WriteStream(ctx, "streamed-write.bin")
	if err != nil {
		t.Fatalf("cloud WriteStream: %v", err)
	}
	if n, err := writeStream.Write([]byte(cloudWriteContent)); err != nil || n != len(cloudWriteContent) {
		t.Fatalf("cloud stream Write = %d, %v", n, err)
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- writeStream.Close(ctx) }()
	select {
	case <-writeBodyReceived:
	case err := <-closeDone:
		t.Fatalf("cloud write Close returned before upload body arrived: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cloud upload body")
	}
	select {
	case err := <-closeDone:
		t.Fatalf("cloud write Close returned before server confirmation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	releaseWrite()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("cloud write Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cloud write Close")
	}
	if err := writeStream.Close(ctx); err != nil {
		t.Fatalf("second cloud write Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	lookups := 0
	fileRequests := []recordedRequest{}
	for _, request := range requests {
		if request.authorization != "Bearer cloud-key" {
			t.Errorf("%s %s authorization = %q", request.method, request.path, request.authorization)
		}
		if request.path == "/v1/volumes/by-name/vol" {
			lookups++
			continue
		}
		if strings.Contains(request.path, "/files") {
			fileRequests = append(fileRequests, request)
		}
	}
	if lookups != 2 {
		t.Fatalf("volume lookups = %d, want 2", lookups)
	}
	if len(fileRequests) != 6 {
		t.Fatalf("file requests = %d, want 6: %+v", len(fileRequests), fileRequests)
	}
	originalPrefix := "/v1/volumes/" + originalID + "/files"
	want := []struct {
		method      string
		path        string
		filePath    string
		contentType string
		body        map[string]any
		rawBody     string
	}{
		{http.MethodGet, originalPrefix, base64.RawURLEncoding.EncodeToString([]byte(".")), "", nil, ""},
		{http.MethodGet, originalPrefix + "/stat", base64.RawURLEncoding.EncodeToString([]byte("target.txt")), "", nil, ""},
		{http.MethodPost, originalPrefix + "/copy", "", "application/json", map[string]any{"from": "from.txt", "to": "to.txt"}, ""},
		{http.MethodPost, originalPrefix + "/rename", "", "application/json", map[string]any{"from": "from.txt", "to": "to.txt"}, ""},
		{http.MethodGet, originalPrefix + "/content", base64.RawURLEncoding.EncodeToString([]byte("streamed-read.bin")), "", nil, ""},
		{http.MethodPut, originalPrefix + "/content", base64.RawURLEncoding.EncodeToString([]byte("streamed-write.bin")), "", nil, cloudWriteContent},
	}
	for i, expected := range want {
		got := fileRequests[i]
		if got.method != expected.method || got.path != expected.path {
			t.Errorf("request %d = %s %s, want %s %s", i, got.method, got.path, expected.method, expected.path)
		}
		if got.filePath != expected.filePath {
			t.Errorf("request %d x-msb-file-path = %q, want %q", i, got.filePath, expected.filePath)
		}
		if expected.contentType != "" && !strings.HasPrefix(got.contentType, expected.contentType) {
			t.Errorf("request %d Content-Type = %q, want %q", i, got.contentType, expected.contentType)
		}
		if expected.body != nil {
			var decoded map[string]any
			if err := json.Unmarshal([]byte(got.body), &decoded); err != nil {
				t.Errorf("request %d decode body %q: %v", i, got.body, err)
			} else {
				for key, value := range expected.body {
					if decoded[key] != value {
						t.Errorf("request %d body[%q] = %v, want %v", i, key, decoded[key], value)
					}
				}
			}
		}
		if expected.rawBody != "" && got.body != expected.rawBody {
			t.Errorf("request %d body = %q, want %q", i, got.body, expected.rawBody)
		}
	}
}

func TestCloudVolumeFsWriteStreamCloseFailure(t *testing.T) {
	setupNative(t)
	const volumeID = "33333333-3333-3333-3333-333333333333"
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
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": "internal", "message": "upload failed"},
			})
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	sink, err := volume.FS().WriteStream(ctx, "failed.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	if n, err := sink.Write([]byte("failed upload")); err != nil || n != len("failed upload") {
		t.Fatalf("Write = %d, %v", n, err)
	}
	closeErr := sink.Close(ctx)
	if closeErr == nil {
		t.Fatal("Close succeeded after rejected upload")
	}
	if second := sink.Close(ctx); second == nil || second.Error() != closeErr.Error() {
		t.Fatalf("second Close = %v, want %v", second, closeErr)
	}
	if _, err := sink.Write([]byte("late")); err == nil || err.Error() != closeErr.Error() {
		t.Fatalf("Write after failed Close = %v, want %v", err, closeErr)
	}
}

func TestVolumeFsCopySameFileAndAliases(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	t.Setenv("MSB_HOME", localTestHome(t))
	t.Setenv("MSB_BACKEND", "local")

	volume, err := CreateVolume(ctx, "copy-same-file")
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	fs := volume.FS()
	if err := fs.WriteString(ctx, "data", "keep me"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if err := os.Link(filepath.Join(fs.Root(), "data"), filepath.Join(fs.Root(), "hardlink")); err != nil {
		t.Fatalf("Link: %v", err)
	}
	pairs := [][2]string{
		{"data", "data"},
		{"data", "hardlink"},
		{"hardlink", "data"},
	}
	if err := os.Symlink("data", filepath.Join(fs.Root(), "symlink")); err == nil {
		pairs = append(pairs, [2]string{"data", "symlink"}, [2]string{"symlink", "data"})
	}
	for _, pair := range pairs {
		t.Run(pair[0]+"->"+pair[1], func(t *testing.T) {
			if err := fs.Copy(ctx, pair[0], pair[1]); err != nil {
				t.Fatalf("Copy(%q, %q): %v", pair[0], pair[1], err)
			}
			got, err := fs.ReadString(ctx, "data")
			if err != nil || got != "keep me" {
				t.Fatalf("after Copy(%q, %q): ReadString = %q, %v", pair[0], pair[1], got, err)
			}
		})
	}
}

func TestVolumeFsCopyValidatesSourceBeforeCreatingDestinationParents(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	fs := &VolumeFs{root: t.TempDir()}

	if err := fs.Mkdir(ctx, "source-dir"); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	err := fs.Copy(ctx, "source-dir", "new-parent/target")
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Op != "copy" || pathErr.Path != "source-dir" || !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("Copy(dir) = %#v, want *os.PathError{Op: copy, Path: source-dir, Err: EISDIR}", err)
	}
	if _, statErr := os.Stat(filepath.Join(fs.Root(), "new-parent")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("destination parent created after directory copy error: %v", statErr)
	}

	// Unreadable file must also fail on source before creating destination parents.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		if err := fs.WriteString(ctx, "locked.txt", "secret"); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
		lockedPath := filepath.Join(fs.Root(), "locked.txt")
		if err := os.Chmod(lockedPath, 0o000); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedPath, 0o644) })
		err = fs.Copy(ctx, "locked.txt", "locked-parent/target")
		if !errors.As(err, &pathErr) || pathErr.Op != "copy" || pathErr.Path != "locked.txt" || !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Copy(unreadable) = %#v, want *os.PathError{Op: copy, Path: locked.txt, Err: permission}", err)
		}
		if _, statErr := os.Stat(filepath.Join(fs.Root(), "locked-parent")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("destination parent created after unreadable source error: %v", statErr)
		}
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) / 2, nil
}

func TestVolumeFsReadStreamCopyToShortWrite(t *testing.T) {
	setupNative(t)
	ctx := context.Background()
	fs := &VolumeFs{root: t.TempDir()}
	if err := fs.WriteString(ctx, "data.txt", "hello world"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	stream, err := fs.ReadStream(ctx, "data.txt")
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	defer stream.Close()

	n, err := stream.CopyTo(ctx, shortWriter{})
	if !errors.Is(err, io.ErrShortWrite) || n != int64(len("hello world")/2) {
		t.Fatalf("CopyTo = %d, %v; want %d, io.ErrShortWrite", n, err, len("hello world")/2)
	}
}

func TestCloudVolumeFsWriteStreamAbortDoesNotFinalizeUpload(t *testing.T) {
	setupNative(t)
	const volumeID = "44444444-4444-4444-4444-444444444444"
	putStarted := make(chan struct{}, 2)
	putAborted := make(chan error, 2)
	completedUploads := make(chan string, 2)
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

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}

	sink, err := volume.FS().WriteStream(ctx, "abandoned.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	// Deterministically wait until the server has accepted the in-flight PUT.
	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for cloud PUT to start")
	}
	if err := sink.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if err := sink.Abort(); err != nil {
		t.Fatalf("second Abort: %v", err)
	}
	select {
	case <-putAborted:
	case body := <-completedUploads:
		t.Fatalf("aborted WriteStream finalized upload with body %q", body)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for aborted PUT to terminate")
	}
	if _, err := sink.Write([]byte("late")); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Write after Abort = %v, want ErrInvalidHandle", err)
	}
	if err := sink.Close(ctx); !IsKind(err, ErrInvalidHandle) {
		t.Fatalf("Close after Abort = %v, want ErrInvalidHandle", err)
	}

	// Control write on the same volume completes cleanly and deferred Abort is a no-op.
	control, err := volume.FS().WriteStream(ctx, "completed.bin")
	if err != nil {
		t.Fatalf("control WriteStream: %v", err)
	}
	defer func() {
		if err := control.Abort(); err != nil {
			t.Errorf("deferred Abort after Close: %v", err)
		}
	}()
	if _, err := control.Write([]byte("completed")); err != nil {
		t.Fatalf("control Write: %v", err)
	}
	if err := control.Close(ctx); err != nil {
		t.Fatalf("control Close: %v", err)
	}
	select {
	case body := <-completedUploads:
		if body != "completed" {
			t.Fatalf("control upload body = %q, want completed", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for control upload")
	}
}

func TestCloudVolumeFsWriteStreamConcurrentClose(t *testing.T) {
	setupNative(t)
	const volumeID = "55555555-5555-5555-5555-555555555555"
	bodyReceived := make(chan struct{}, 1)
	releaseServer := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseServer) }) }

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
			_, _ = io.Copy(io.Discard, r.Body)
			select {
			case bodyReceived <- struct{}{}:
			default:
			}
			select {
			case <-releaseServer:
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{"code": "internal", "message": "concurrent close failed"},
			})
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	// Register release after server.Close so LIFO defer unblocks the handler
	// before server shutdown waits on active connections.
	defer release()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	sink, err := volume.FS().WriteStream(ctx, "concurrent.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	if _, err := sink.Write([]byte("payload")); err != nil {
		t.Fatalf("Write: %v", err)
	}

	firstDone := make(chan error, 1)
	go func() { firstDone <- sink.Close(ctx) }()

	// Wait until the first Close has sent Finish and the server is holding the response.
	select {
	case <-bodyReceived:
	case err := <-firstDone:
		t.Fatalf("first Close returned before server received body: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server to receive PUT body")
	}

	secondDone := make(chan error, 1)
	writeDone := make(chan error, 1)
	go func() { secondDone <- sink.Close(ctx) }()
	go func() { writeDone <- sink.WriteCtx(ctx, []byte("during-close")) }()

	// Neither concurrent Close nor WriteCtx may return early before the upload fails.
	select {
	case err := <-secondDone:
		t.Fatalf("concurrent Close returned early before upload failed: %v", err)
	case err := <-writeDone:
		t.Fatalf("concurrent WriteCtx returned early before upload failed: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	release()

	var firstErr, secondErr, writeErr error
	for _, slot := range []struct {
		name string
		ch   chan error
		dst  *error
	}{
		{"first Close", firstDone, &firstErr},
		{"second Close", secondDone, &secondErr},
		{"concurrent WriteCtx", writeDone, &writeErr},
	} {
		select {
		case *slot.dst = <-slot.ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", slot.name)
		}
	}
	if firstErr == nil {
		t.Fatal("first Close succeeded despite 500 response")
	}
	if secondErr == nil || secondErr.Error() != firstErr.Error() {
		t.Fatalf("second Close = %v, want %v", secondErr, firstErr)
	}
	if writeErr == nil || writeErr.Error() != firstErr.Error() {
		t.Fatalf("concurrent WriteCtx = %v, want %v", writeErr, firstErr)
	}
}

func TestCloudVolumeFsReadStreamRepeatedRecvAndCopyToAfterEOF(t *testing.T) {
	setupNative(t)
	const volumeID = "77777777-7777-7777-7777-777777777777"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("eof-check"))
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	stream, err := volume.FS().ReadStream(ctx, "eof.bin")
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	defer stream.Close()

	var buf bytes.Buffer
	if n, err := stream.CopyTo(ctx, &buf); err != nil || n != int64(len("eof-check")) || buf.String() != "eof-check" {
		t.Fatalf("first CopyTo = %d, %q, %v", n, buf.String(), err)
	}
	for i := 0; i < 2; i++ {
		chunk, err := stream.Recv(ctx)
		if err != nil || chunk != nil {
			t.Fatalf("Recv #%d after EOF = %q, %v; want nil, nil", i+1, chunk, err)
		}
	}
	buf.Reset()
	if n, err := stream.CopyTo(ctx, &buf); err != nil || n != 0 || buf.Len() != 0 {
		t.Fatalf("CopyTo after EOF = %d, %q, %v; want 0, \"\", nil", n, buf.String(), err)
	}
}

func TestVolumeFsRejectsInvalidUTF8PathsAndLossyListEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames are UTF-16")
	}
	setupNative(t)
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}

	// Create a real file whose name contains U+FFFD so any lossy JSON replacement
	// of "\xff" would collide with it.
	replacementName := "file\uFFFD"
	if err := fs.WriteString(ctx, replacementName, "keep-replacement"); err != nil {
		t.Fatalf("WriteString(replacement): %v", err)
	}
	if err := fs.WriteString(ctx, "src.txt", "new-data"); err != nil {
		t.Fatalf("WriteString(src): %v", err)
	}

	invalid := "file\xff"
	for name, op := range map[string]func() error{
		"read":         func() error { _, err := fs.Read(ctx, invalid); return err },
		"write":        func() error { return fs.WriteString(ctx, invalid, "corrupted") },
		"mkdir":        func() error { return fs.Mkdir(ctx, invalid) },
		"remove":       func() error { return fs.Remove(ctx, invalid) },
		"remove_all":   func() error { return fs.RemoveAll(ctx, invalid) },
		"exists":       func() error { _, err := fs.Exists(ctx, invalid); return err },
		"list":         func() error { _, err := fs.List(ctx, invalid); return err },
		"stat":         func() error { _, err := fs.Stat(ctx, invalid); return err },
		"copy_dst":     func() error { return fs.Copy(ctx, "src.txt", invalid) },
		"copy_src":     func() error { return fs.Copy(ctx, invalid, "dst.txt") },
		"rename_dst":   func() error { return fs.Rename(ctx, "src.txt", invalid) },
		"rename_src":   func() error { return fs.Rename(ctx, invalid, "dst.txt") },
		"read_stream":  func() error { _, err := fs.ReadStream(ctx, invalid); return err },
		"write_stream": func() error { _, err := fs.WriteStream(ctx, invalid); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := op(); !IsKind(err, ErrInvalidArgument) {
				t.Fatalf("%s(%q) = %v, want ErrInvalidArgument", name, invalid, err)
			}
		})
	}
	if got, err := fs.ReadString(ctx, replacementName); err != nil || got != "keep-replacement" {
		t.Fatalf("replacement file was mutated: %q, %v", got, err)
	}
	if got, err := fs.ReadString(ctx, "src.txt"); err != nil || got != "new-data" {
		t.Fatalf("source file was mutated: %q, %v", got, err)
	}
	if exists, err := fs.Exists(ctx, "dst.txt"); err != nil || exists {
		t.Fatalf("unexpected dst.txt created: %v, %v", exists, err)
	}

	t.Run("non_utf8_disk_entry", func(t *testing.T) {
		// A real non-UTF-8 entry on disk must cause List to fail explicitly rather
		// than returning a lossy U+FFFD filename.
		if err := os.WriteFile(filepath.Join(root, "bad\xffname"), []byte("raw"), 0o644); err != nil {
			// Some filesystems (e.g. macOS APFS) reject non-UTF-8 filenames at the VFS layer.
			t.Skipf("filesystem does not allow non-UTF-8 filenames: %v", err)
		}
		if entries, err := fs.List(ctx, "."); err == nil {
			t.Fatalf("List returned %+v on directory with non-UTF-8 entry; want error", entries)
		}
	})
}

func TestCloudVolumeFsReadStreamInFlightCancellationIsTerminal(t *testing.T) {
	setupNative(t)
	const volumeID = "88888888-8888-8888-8888-888888888888"
	firstChunkFlushed := make(chan struct{}, 1)
	releaseSecondChunk := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSecondChunk) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			w.Header().Set("Content-Type", "application/octet-stream")
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Errorf("ResponseWriter does not implement http.Flusher")
				return
			}
			_, _ = w.Write([]byte("chunk-1"))
			flusher.Flush()
			select {
			case firstChunkFlushed <- struct{}{}:
			default:
			}
			select {
			case <-releaseSecondChunk:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("chunk-2"))
			flusher.Flush()
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	defer release()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	stream, err := volume.FS().ReadStream(ctx, "chunked.bin")
	if err != nil {
		t.Fatalf("ReadStream: %v", err)
	}
	defer stream.Close()

	// Pre-canceled context before dispatch must NOT poison the stream.
	preCanceled, preCancel := context.WithCancel(ctx)
	preCancel()
	if _, err := stream.Recv(preCanceled); !IsKind(err, ErrCancelled) {
		t.Fatalf("pre-canceled Recv = %v, want ErrCancelled", err)
	}
	chunk, err := stream.Recv(ctx)
	if err != nil || string(chunk) != "chunk-1" {
		t.Fatalf("Recv after pre-canceled ctx = %q, %v; want chunk-1", chunk, err)
	}

	// In-flight cancellation marks the stream terminal so later Recv calls
	// refuse instead of silently skipping bytes.
	inFlightCtx, cancelInFlight := context.WithCancel(ctx)
	recvDone := make(chan error, 1)
	go func() {
		_, err := stream.Recv(inFlightCtx)
		recvDone <- err
	}()
	select {
	case <-firstChunkFlushed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first chunk flush")
	}
	// Let the second Recv enter native wait, then cancel it.
	time.Sleep(30 * time.Millisecond)
	cancelInFlight()

	select {
	case err := <-recvDone:
		if !IsKind(err, ErrCancelled) {
			t.Fatalf("in-flight canceled Recv = %v, want ErrCancelled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled Recv")
	}
	release()

	if _, err := stream.Recv(ctx); !IsKind(err, ErrFilesystem) {
		t.Fatalf("Recv after in-flight cancellation = %v, want ErrFilesystem (uncertain)", err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("Close after uncertain Recv: %v", err)
	}
}

func TestCloudVolumeFsWriteStreamAbortInterruptsBlockedWrite(t *testing.T) {
	setupNative(t)
	const volumeID = "99999999-9999-9999-9999-999999999999"
	putStarted := make(chan struct{}, 1)
	holdHandler := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(holdHandler) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			select {
			case putStarted <- struct{}{}:
			default:
			}
			// Stall without draining r.Body so TCP and the Rust upload channel fill up.
			select {
			case <-holdHandler:
			case <-r.Context().Done():
			}
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	defer release()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	sink, err := volume.FS().WriteStream(ctx, "stalled.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stalled PUT to start")
	}

	// Fill the upload channel (capacity 8) + TCP send buffer until WriteCtx blocks.
	chunk := bytes.Repeat([]byte("z"), 256*1024)
	writeDone := make(chan error, 1)
	writing := make(chan struct{})
	go func() {
		defer close(writing)
		for i := 0; i < 64; i++ {
			if err := sink.WriteCtx(ctx, chunk); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- nil
	}()

	// Wait briefly for the writer goroutine to block on backpressure, then Abort.
	select {
	case err := <-writeDone:
		t.Fatalf("writer finished unexpectedly before Abort: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	if err := sink.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}

	select {
	case err := <-writeDone:
		if !IsKind(err, ErrInvalidHandle) {
			t.Fatalf("blocked WriteCtx after Abort = %v, want ErrInvalidHandle", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Abort did not interrupt blocked WriteCtx")
	}
	<-writing
}

func TestCloudVolumeFsWriteStreamInFlightCancellationIsTerminal(t *testing.T) {
	setupNative(t)
	const volumeID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	putStarted := make(chan struct{}, 1)
	holdHandler := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(holdHandler) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			select {
			case putStarted <- struct{}{}:
			default:
			}
			select {
			case <-holdHandler:
			case <-r.Context().Done():
			}
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	defer release()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	sink, err := volume.FS().WriteStream(ctx, "cancel-write.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}
	defer sink.Abort()

	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stalled PUT to start")
	}

	// Pre-canceled context before dispatch must NOT taint the sink.
	preCanceled, preCancel := context.WithCancel(ctx)
	preCancel()
	if err := sink.WriteCtx(preCanceled, []byte("untouched")); !IsKind(err, ErrCancelled) {
		t.Fatalf("pre-canceled WriteCtx = %v, want ErrCancelled", err)
	}

	// Fill the upload queue until a WriteCtx blocks in flight, then cancel it.
	chunk := bytes.Repeat([]byte("w"), 256*1024)
	inFlightCtx, cancelInFlight := context.WithCancel(ctx)
	writeDone := make(chan error, 1)
	go func() {
		for i := 0; i < 64; i++ {
			if err := sink.WriteCtx(inFlightCtx, chunk); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- nil
	}()
	select {
	case err := <-writeDone:
		t.Fatalf("WriteCtx finished unexpectedly before cancellation: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancelInFlight()

	select {
	case err := <-writeDone:
		if !IsKind(err, ErrCancelled) {
			t.Fatalf("in-flight canceled WriteCtx = %v, want ErrCancelled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for canceled WriteCtx")
	}

	// Subsequent writes must be refused because the stream state is uncertain.
	if err := sink.WriteCtx(ctx, []byte("after-cancel")); !IsKind(err, ErrFilesystem) {
		t.Fatalf("WriteCtx after in-flight cancellation = %v, want ErrFilesystem (uncertain)", err)
	}
	if err := sink.Abort(); err != nil {
		t.Fatalf("Abort after uncertain WriteCtx: %v", err)
	}
}

func TestCloudVolumeFsWriteStreamCanceledCloseUnblocksBlockedWrite(t *testing.T) {
	setupNative(t)
	const volumeID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	putStarted := make(chan struct{}, 1)
	holdHandler := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(holdHandler) }) }

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/volumes/by-name/vol":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         volumeID,
				"name":       "vol",
				"kind":       "managed",
				"status":     "active",
				"created_at": "2026-01-01T00:00:00Z",
				"updated_at": "2026-01-01T00:00:00Z",
			})
		case r.Method == http.MethodPut && r.URL.Path == "/v1/volumes/"+volumeID+"/files/content":
			select {
			case putStarted <- struct{}{}:
			default:
			}
			select {
			case <-holdHandler:
			case <-r.Context().Done():
			}
		default:
			t.Errorf("unexpected cloud request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	defer release()

	remote, err := NewRemoteContextWithURL(server.URL, "cloud-key")
	if err != nil {
		t.Fatalf("NewRemoteContextWithURL: %v", err)
	}
	ctx := context.Background()
	volume, err := remote.Volumes().Get(ctx, "vol")
	if err != nil {
		t.Fatalf("Get volume: %v", err)
	}
	sink, err := volume.FS().WriteStream(ctx, "canceled-close.bin")
	if err != nil {
		t.Fatalf("WriteStream: %v", err)
	}

	select {
	case <-putStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stalled PUT to start")
	}

	// Saturate backpressure so WriteCtx blocks holding the native stream mutex.
	chunk := bytes.Repeat([]byte("c"), 256*1024)
	writeDone := make(chan error, 1)
	go func() {
		for i := 0; i < 64; i++ {
			if err := sink.WriteCtx(ctx, chunk); err != nil {
				writeDone <- err
				return
			}
		}
		writeDone <- nil
	}()
	select {
	case err := <-writeDone:
		t.Fatalf("WriteCtx finished unexpectedly before Close: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	// Close blocks on the writer's mutex after removing the registry entry;
	// canceling Close must signal the abort token so the blocked WriteCtx unblocks.
	closeCtx, cancelClose := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelClose()
	closeErr := sink.Close(closeCtx)
	if !IsKind(closeErr, ErrCancelled) {
		t.Fatalf("canceled Close = %v, want ErrCancelled", closeErr)
	}

	select {
	case err := <-writeDone:
		if err == nil {
			t.Fatal("blocked WriteCtx unexpectedly succeeded after canceled Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled Close stranded blocked WriteCtx")
	}
}
