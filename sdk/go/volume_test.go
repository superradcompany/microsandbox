package microsandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestVolumeName(t *testing.T) {
	v := &Volume{name: "my-volume"}
	if v.Name() != "my-volume" {
		t.Errorf("Name() = %q, want %q", v.Name(), "my-volume")
	}
}

// Invalid host-rooted and parent paths are rejected even before loading native
// code. Symlink confinement is exercised against the native implementation.
func TestVolumeFsPathEscape(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	fs := &VolumeFs{root: root}
	volumeRoot := filepath.VolumeName(root) + string(filepath.Separator)

	cases := []struct {
		name string
		rel  string
	}{
		{"parent traversal", "../escape"},
		{"deep traversal", "a/b/../../../escape"},
		{"absolute path", filepath.Join(volumeRoot, "etc", "passwd")},
		{"rooted forward slash", "/absolute"},
		{"rooted separator", string(filepath.Separator) + "absolute"},
		{"absolute under root", filepath.Join(root, "..", "escape")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := fs.Read(ctx, c.rel); !errors.Is(err, ErrPathEscape) {
				t.Errorf("Read(%q): want ErrPathEscape, got %v", c.rel, err)
			}
			if err := fs.Write(ctx, c.rel, []byte("x")); !errors.Is(err, ErrPathEscape) {
				t.Errorf("Write(%q): want ErrPathEscape, got %v", c.rel, err)
			}
			if _, err := fs.Exists(ctx, c.rel); !errors.Is(err, ErrPathEscape) {
				t.Errorf("Exists(%q): want ErrPathEscape, got %v", c.rel, err)
			}
			if err := fs.Remove(ctx, c.rel); !errors.Is(err, ErrPathEscape) {
				t.Errorf("Remove(%q): want ErrPathEscape, got %v", c.rel, err)
			}
		})
	}
}

func TestVolumeFsEmptyRoot(t *testing.T) {
	fs := &VolumeFs{root: ""}
	if _, err := fs.Read(context.Background(), "anything"); err == nil {
		t.Error("expected error on empty root")
	}
}

func TestVolumeFsHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	fs := &VolumeFs{root: t.TempDir()}
	if _, err := fs.Read(ctx, "anything"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read() = %v, want context.Canceled", err)
	}
}

func TestCloudVolumeFsTargetUsesImmutableID(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	info := &ffi.VolumeHandleInfo{ID: &id, Name: "reusable-name"}

	if got := volumeFsTarget(info); got != "cloud-id:"+id {
		t.Fatalf("volumeFsTarget() = %q, want immutable cloud ID", got)
	}
}

func TestDefaultVolumeCannotBeRemoved(t *testing.T) {
	handle := &Volume{isDefault: true}
	err := handle.Destroy(context.Background())
	if !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Remove() = %v, want ErrUnsupportedOperation", err)
	}
}

func TestVolumeFsStreamErrorWrapping(t *testing.T) {
	enospc := int32(syscall.ENOSPC)
	localErr := wrapVolumeStreamError(&ffi.Error{Kind: "volume_path_not_found", OSError: &enospc}, true, "write", "logs/app.log")
	var pathErr *os.PathError
	if !errors.As(localErr, &pathErr) {
		t.Fatalf("local stream error = %T %v, want *os.PathError", localErr, localErr)
	}
	if pathErr.Op != "write" || pathErr.Path != "logs/app.log" {
		t.Fatalf("local stream path error = %+v, want write logs/app.log", pathErr)
	}
	if !errors.Is(localErr, syscall.ENOSPC) {
		t.Fatalf("local stream error = %v, want ENOSPC", localErr)
	}

	missingErr := wrapVolumeStreamError(&ffi.Error{Kind: "volume_path_not_found"}, true, "read", "missing.txt")
	if !errors.Is(missingErr, os.ErrNotExist) {
		t.Fatalf("local missing stream error = %v, want not exist", missingErr)
	}
	if !errors.As(missingErr, &pathErr) || pathErr.Path != "missing.txt" {
		t.Fatalf("local missing stream error = %+v, want path missing.txt", pathErr)
	}

	cloudErr := wrapVolumeStreamError(&ffi.Error{Kind: "volume_path_not_found", OSError: &enospc}, false, "write", "logs/app.log")
	var cloudPathErr *os.PathError
	if errors.As(cloudErr, &cloudPathErr) {
		t.Fatalf("cloud stream error = %T, must stay wrapped FFI error", cloudErr)
	}
}

func TestUnknownVolumeFsOperation(t *testing.T) {
	unknownArgument := &ffi.Error{Kind: ffi.KindInvalidArgument, Message: "unknown volume fs operation"}
	unknownLocalConfig := &ffi.Error{Kind: ffi.KindInvalidConfig, Message: "invalid config: unknown local volume fs operation"}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"cloud unknown argument", unknownArgument, true},
		{"local pre-confined unknown argument", unknownArgument, true},
		{"local current unknown config", unknownLocalConfig, true},
		{"wrapped unknown argument", fmt.Errorf("dispatch: %w", unknownArgument), true},
		{"wrapped unknown config", fmt.Errorf("dispatch: %w", unknownLocalConfig), true},
		{"cloud wrapped sdk error", &Error{Kind: ErrInvalidArgument, Message: "unknown volume fs operation"}, true},
		{"local wrapped sdk error", &Error{Kind: ErrInvalidConfig, Message: "invalid config: unknown local volume fs operation"}, true},
		{"unrelated invalid argument", &ffi.Error{Kind: ffi.KindInvalidArgument, Message: "missing volume fs destination"}, false},
		{"unrelated invalid config", &ffi.Error{Kind: ffi.KindInvalidConfig, Message: "invalid config: ambiguous symlink/.. volume path"}, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := unknownVolumeFsOperation(tc.err); got != tc.want {
				t.Fatalf("unknownVolumeFsOperation(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
