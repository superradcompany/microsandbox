//go:build integration && microsandbox_ffi_path

package integration

import (
	"os"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// fsSetUint64 returns a pointer to a size field without a separate helper
// variable at every call site.
func fsSetUint64(value uint64) *uint64 {
	return &value
}

func TestFsMetadataWithOlderGuest(t *testing.T) {
	if os.Getenv("MSB_GO_TEST_LEGACY_FS_GUEST") != "1" {
		t.Skip("requires a runtime with a pre-generation-15 guest agent")
	}

	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()
	const path = "/tmp/fs-metadata-legacy.txt"
	const original = "original"
	if err := fs.WriteString(ctx, path, original); err != nil {
		t.Fatal(err)
	}
	cleanupGuestPath(t, path, func() error { return fs.Remove(ctx, path) })

	if dir, err := fs.OpenDir(ctx, "/tmp"); !microsandbox.IsKind(err, microsandbox.ErrUnsupportedOperation) {
		if dir != nil {
			_ = dir.Close()
		}
		t.Fatalf("OpenDir on older guest = %v, want ErrUnsupportedOperation", err)
	}
	if _, err := fs.List(ctx, "/tmp"); err != nil {
		t.Fatalf("path listing on older guest: %v", err)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	size := uint64(3)
	mtime := time.Unix(1_700_000_000, 0)
	attrs := microsandbox.FsSetAttrs{Size: &size, ModTime: &mtime}
	before, err := handle.Stat(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.SetStat(ctx, path, false, attrs); !microsandbox.IsKind(err, microsandbox.ErrUnsupportedOperation) {
		t.Fatalf("no-follow path resize on older guest = %v, want ErrUnsupportedOperation", err)
	}
	if err := handle.SetStat(ctx, attrs); !microsandbox.IsKind(err, microsandbox.ErrUnsupportedOperation) {
		t.Fatalf("handle timestamp update on older guest = %v, want ErrUnsupportedOperation", err)
	}
	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Size != int64(len(original)) {
		t.Fatalf("file size after rejected timestamp and size update = %d, want %d", stat.Size, len(original))
	}
	if !stat.ModTime.Equal(before.ModTime) {
		t.Fatalf("modification time after rejected updates = %v, want %v", stat.ModTime, before.ModTime)
	}

	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{Size: &size}); err != nil {
		t.Fatalf("handle resize on older guest: %v", err)
	}
	data, err := handle.ReadAt(ctx, 0, nil)
	if err != nil || string(data) != original[:size] {
		t.Fatalf("file after supported handle resize = %q, %v", data, err)
	}

	if err := fs.SetStat(ctx, path, true, microsandbox.FsSetAttrs{Size: fsSetUint64(2)}); err != nil {
		t.Fatalf("following path resize on older guest: %v", err)
	}
	data, err = handle.ReadAt(ctx, 0, nil)
	if err != nil || string(data) != original[:2] {
		t.Fatalf("file after following path resize = %q, %v", data, err)
	}
}

// TestFsSetStatPathFields applies every supported path attribute and verifies
// both truncation and extension, plus whole-second timestamps.
func TestFsSetStatPathFields(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-setstat-path.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

	if err := fs.SetStat(ctx, path, false, microsandbox.FsSetAttrs{Size: fsSetUint64(10)}); err != nil {
		t.Fatalf("SetStat extend regular file without following symlinks: %v", err)
	}
	stat, err := fs.Stat(ctx, path)
	if err != nil {
		t.Fatalf("Stat after extend: %v", err)
	}
	if stat.Size != 10 {
		t.Errorf("extended size = %d, want 10", stat.Size)
	}

	mode := uint32(0o640)
	uid := uint32(1234)
	gid := uint32(5678)
	accessTime := time.Unix(1_690_000_000, 0)
	modTime := time.Unix(1_690_000_100, 0)
	attrs := microsandbox.FsSetAttrs{
		Mode:       &mode,
		UID:        &uid,
		GID:        &gid,
		Size:       fsSetUint64(3),
		AccessTime: &accessTime,
		ModTime:    &modTime,
	}
	if err := fs.SetStat(ctx, path, true, attrs); err != nil {
		t.Fatalf("SetStat: %v", err)
	}

	stat, err = fs.Stat(ctx, path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := stat.Mode & 0o777; got != mode {
		t.Errorf("Mode = %#o, want %#o", got, mode)
	}
	if stat.UID != uid || stat.GID != gid {
		t.Errorf("ownership = %d:%d, want %d:%d", stat.UID, stat.GID, uid, gid)
	}
	if stat.Size != 3 {
		t.Errorf("truncated size = %d, want 3", stat.Size)
	}
	if got := stat.AccessTime.Unix(); got != accessTime.Unix() {
		t.Errorf("AccessTime = %d, want %d", got, accessTime.Unix())
	}
	if got := stat.ModTime.Unix(); got != modTime.Unix() {
		t.Errorf("ModTime = %d, want %d", got, modTime.Unix())
	}
}

// TestFsSetStatHandleFields applies the same attributes through an open file
// handle.
func TestFsSetStatHandleFields(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-setstat-handle.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	mode := uint32(0o600)
	uid := uint32(2234)
	gid := uint32(2678)
	accessTime := time.Unix(1_690_000_200, 0)
	modTime := time.Unix(1_690_000_300, 0)
	attrs := microsandbox.FsSetAttrs{
		Mode:       &mode,
		UID:        &uid,
		GID:        &gid,
		Size:       fsSetUint64(4),
		AccessTime: &accessTime,
		ModTime:    &modTime,
	}
	if err := handle.SetStat(ctx, attrs); err != nil {
		t.Fatalf("SetStat: %v", err)
	}

	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := stat.Mode & 0o777; got != mode {
		t.Errorf("Mode = %#o, want %#o", got, mode)
	}
	if stat.UID != uid || stat.GID != gid {
		t.Errorf("ownership = %d:%d, want %d:%d", stat.UID, stat.GID, uid, gid)
	}
	if stat.Size != 4 {
		t.Errorf("size = %d, want 4", stat.Size)
	}
	if got := stat.AccessTime.Unix(); got != accessTime.Unix() {
		t.Errorf("AccessTime = %d, want %d", got, accessTime.Unix())
	}
	if got := stat.ModTime.Unix(); got != modTime.Unix() {
		t.Errorf("ModTime = %d, want %d", got, modTime.Unix())
	}
}

// TestFsSetStatFollowSymlink verifies followSymlink false changes the link
// itself while true changes its target, and that resizing a symlink without
// following is rejected.
func TestFsSetStatFollowSymlink(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-setstat-symlink"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })

	target := dir + "/target.txt"
	link := dir + "/link"
	if err := fs.WriteString(ctx, target, "target"); err != nil {
		t.Fatalf("Write target: %v", err)
	}
	if _, err := sb.Exec(ctx, "ln", []string{"-s", "target.txt", link}); err != nil {
		t.Fatalf("ln: %v", err)
	}

	// Following a symlink can refresh its access time under relatime, so the
	// link is identified by its modification time, which following leaves
	// unchanged.
	linkMod := time.Unix(1_680_000_100, 0)
	if err := fs.SetStat(ctx, link, false, microsandbox.FsSetAttrs{
		ModTime: &linkMod,
	}); err != nil {
		t.Fatalf("SetStat link without follow: %v", err)
	}

	targetMod := time.Unix(1_680_000_300, 0)
	if err := fs.SetStat(ctx, link, true, microsandbox.FsSetAttrs{
		ModTime: &targetMod,
	}); err != nil {
		t.Fatalf("SetStat link with follow: %v", err)
	}

	targetStat, err := fs.Stat(ctx, target)
	if err != nil {
		t.Fatalf("Stat target: %v", err)
	}
	if got := targetStat.ModTime.Unix(); got != targetMod.Unix() {
		t.Errorf("target ModTime = %d, want %d", got, targetMod.Unix())
	}

	// A symlink has no length of its own, so resizing without following must
	// be refused rather than truncating the target.
	size := uint64(0)
	if err := fs.SetStat(ctx, link, false, microsandbox.FsSetAttrs{Size: &size}); err == nil {
		t.Fatal("SetStat size on link without follow succeeded, want error")
	}
	targetStat, err = fs.Stat(ctx, target)
	if err != nil {
		t.Fatalf("Stat target after rejected resize: %v", err)
	}
	if got, want := targetStat.Size, int64(len("target")); got != want {
		t.Errorf("target Size after rejected resize = %d, want %d", got, want)
	}

	entries, err := fs.List(ctx, dir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	var linkEntry *microsandbox.FsEntry
	for i := range entries {
		if entries[i].Path == link {
			linkEntry = &entries[i]
			break
		}
	}
	if linkEntry == nil {
		t.Fatalf("link entry missing from %#v", entries)
	}
	if linkEntry.Kind != microsandbox.FsEntryKindSymlink {
		t.Errorf("link kind = %q, want %q", linkEntry.Kind, microsandbox.FsEntryKindSymlink)
	}
	if got := linkEntry.ModTime.Unix(); got != linkMod.Unix() {
		t.Errorf("link ModTime = %d, want %d", got, linkMod.Unix())
	}
}

// TestFsSetStatZeroAttrsNoOp verifies the zero value returns without reaching
// the guest, and that a closed handle still reports ErrInvalidHandle first.
func TestFsSetStatZeroAttrsNoOp(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	// A missing path would fail if the guest were contacted.
	if err := fs.SetStat(ctx, "/tmp/fs-setstat-missing-zero", true, microsandbox.FsSetAttrs{}); err != nil {
		t.Fatalf("SetStat zero attrs on missing path = %v, want nil", err)
	}

	const path = "/tmp/fs-setstat-zero.txt"
	if err := fs.WriteString(ctx, path, "payload"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{}); err != nil {
		t.Fatalf("handle SetStat zero attrs = %v, want nil", err)
	}
	if err := handle.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{}); !microsandbox.IsKind(err, microsandbox.ErrInvalidHandle) {
		t.Fatalf("handle SetStat after Close = %v, want ErrInvalidHandle", err)
	}
}

// TestFsSetStatNilFieldsUnchanged verifies omitted fields are not rewritten on
// either the path or the handle variant.
func TestFsSetStatNilFieldsUnchanged(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-setstat-nil-fields.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

	before, err := fs.Stat(ctx, path)
	if err != nil {
		t.Fatalf("Stat before: %v", err)
	}
	mode := uint32(0o600)
	if err := fs.SetStat(ctx, path, true, microsandbox.FsSetAttrs{Mode: &mode}); err != nil {
		t.Fatalf("SetStat mode: %v", err)
	}
	after, err := fs.Stat(ctx, path)
	if err != nil {
		t.Fatalf("Stat after: %v", err)
	}
	if got := after.Mode & 0o777; got != mode {
		t.Errorf("Mode = %#o, want %#o", got, mode)
	}
	if after.UID != before.UID || after.GID != before.GID {
		t.Errorf("ownership changed to %d:%d, want %d:%d", after.UID, after.GID, before.UID, before.GID)
	}
	if after.Size != before.Size {
		t.Errorf("size changed to %d, want %d", after.Size, before.Size)
	}

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	handleBefore, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat handle before: %v", err)
	}
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{Size: fsSetUint64(2)}); err != nil {
		t.Fatalf("handle SetStat size: %v", err)
	}
	handleAfter, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("Stat handle after: %v", err)
	}
	if handleAfter.Size != 2 {
		t.Errorf("handle size = %d, want 2", handleAfter.Size)
	}
	if handleAfter.Mode != handleBefore.Mode {
		t.Errorf("handle mode changed to %#o, want %#o", handleAfter.Mode, handleBefore.Mode)
	}
	if handleAfter.UID != handleBefore.UID || handleAfter.GID != handleBefore.GID {
		t.Errorf("handle ownership changed to %d:%d, want %d:%d", handleAfter.UID, handleAfter.GID, handleBefore.UID, handleBefore.GID)
	}
}

// TestFsSetStatGuestRejection verifies a guest rejection is surfaced rather
// than swallowed: a directory cannot be resized.
func TestFsSetStatGuestRejection(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const dir = "/tmp/fs-setstat-dir-error"
	if err := fs.Mkdir(ctx, dir); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	cleanupGuestPath(t, "directory "+dir, func() error { return fs.RemoveDir(ctx, dir) })

	err := fs.SetStat(ctx, dir, true, microsandbox.FsSetAttrs{Size: fsSetUint64(1)})
	if err == nil {
		t.Fatal("SetStat size on a directory = nil, want the guest error")
	}
	if !microsandbox.IsKind(err, microsandbox.ErrFilesystem) {
		t.Fatalf("SetStat size on a directory = %v, want ErrFilesystem", err)
	}
}

// TestFsSetStatRejectsEmbeddedNUL verifies a NUL-bearing path is rejected
// instead of being truncated into a different entry before the guest call.
func TestFsSetStatRejectsEmbeddedNUL(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-setstat-nul.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })

	err := fs.SetStat(ctx, path+"\x00suffix", true, microsandbox.FsSetAttrs{Size: fsSetUint64(0)})
	if !microsandbox.IsKind(err, microsandbox.ErrInvalidArgument) {
		t.Fatalf("SetStat with embedded NUL = %v, want ErrInvalidArgument", err)
	}

	got, err := fs.ReadString(ctx, path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "abcdef" {
		t.Fatalf("content = %q, want %q; the prefix path was modified", got, "abcdef")
	}
}

// TestFsSetStatHandleTimesUseTheDescriptor verifies handle times still update
// after a rename or unlink and that an omitted time comes from the open file,
// not from a replacement at the original path.
func TestFsSetStatHandleTimesUseTheDescriptor(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)
	fs := sb.FS()

	const path = "/tmp/fs-setstat-handle-times.txt"
	const moved = "/tmp/fs-setstat-handle-times-moved.txt"
	if err := fs.WriteString(ctx, path, "abcdef"); err != nil {
		t.Fatalf("Write: %v", err)
	}
	cleanupGuestPath(t, "file "+path, func() error { return fs.Remove(ctx, path) })
	cleanupGuestPath(t, "moved file "+moved, func() error { return fs.Remove(ctx, moved) })

	handle, err := fs.OpenFile(ctx, path, microsandbox.FsOpenOptions{Read: true, Write: true})
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	t.Cleanup(func() { _ = handle.Close() })

	atime := time.Unix(1_600_000_000, 0)
	mtime := time.Unix(1_600_000_100, 0)
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{AccessTime: &atime, ModTime: &mtime}); err != nil {
		t.Fatalf("SetStat baseline: %v", err)
	}

	if err := fs.Rename(ctx, path, moved); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := fs.WriteString(ctx, path, "replacement"); err != nil {
		t.Fatalf("Write replacement: %v", err)
	}
	replacementAtime := time.Unix(1_600_000_200, 0)
	replacementMtime := time.Unix(1_600_000_300, 0)
	if err := fs.SetStat(ctx, path, true, microsandbox.FsSetAttrs{
		AccessTime: &replacementAtime,
		ModTime:    &replacementMtime,
	}); err != nil {
		t.Fatalf("SetStat replacement: %v", err)
	}

	updatedAtime := time.Unix(1_600_000_400, 0)
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{AccessTime: &updatedAtime}); err != nil {
		t.Fatalf("handle SetStat after rename: %v", err)
	}
	stat, err := handle.Stat(ctx)
	if err != nil {
		t.Fatalf("handle Stat: %v", err)
	}
	if !stat.AccessTime.Equal(updatedAtime) {
		t.Errorf("access time = %v, want %v", stat.AccessTime, updatedAtime)
	}
	if !stat.ModTime.Equal(mtime) {
		t.Errorf("mod time = %v, want the open file's %v, not the replacement's %v", stat.ModTime, mtime, replacementMtime)
	}

	if err := fs.Remove(ctx, path); err != nil {
		t.Fatalf("Remove replacement: %v", err)
	}
	updatedMtime := time.Unix(1_600_000_500, 0)
	if err := handle.SetStat(ctx, microsandbox.FsSetAttrs{ModTime: &updatedMtime}); err != nil {
		t.Fatalf("handle SetStat after unlink: %v", err)
	}
	stat, err = handle.Stat(ctx)
	if err != nil {
		t.Fatalf("handle Stat after unlink: %v", err)
	}
	if !stat.AccessTime.Equal(updatedAtime) {
		t.Errorf("access time = %v, want preserved %v", stat.AccessTime, updatedAtime)
	}
	if !stat.ModTime.Equal(updatedMtime) {
		t.Errorf("mod time = %v, want %v", stat.ModTime, updatedMtime)
	}
}
