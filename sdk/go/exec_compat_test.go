//go:build surface_compat

package microsandbox

import (
	"context"
	"os"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestShellStdinBytesRefusesOlderNativeLibraryBeforeLookup(t *testing.T) {
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating the exec stdin marker")
	}
	if err := ffi.Load(path); err != nil {
		t.Fatal(err)
	}
	sb := &Sandbox{inner: &ffi.Sandbox{}}

	_, err := sb.Shell(context.Background(), "true", WithExecStdinBytes([]byte("hello")))
	if !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("Shell = %v, want ErrUnsupportedOperation before shell lookup", err)
	}

	_, err = sb.ShellStream(context.Background(), "true", WithExecStdinBytes([]byte("hello")))
	if !IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("ShellStream = %v, want ErrUnsupportedOperation before shell lookup", err)
	}
}

func TestExecRlimitsRefuseOlderNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating the exec rlimit marker")
	}
	if err := ffi.Load(path); err != nil {
		t.Fatal(err)
	}
	sb := &Sandbox{inner: &ffi.Sandbox{}}
	opts := []ExecOption{WithExecRlimits(Rlimit{Resource: RlimitNofile, Soft: 1, Hard: 2})}

	for name, run := range map[string]func() error{
		"exec":           func() error { _, err := sb.Exec(context.Background(), "true", nil, opts...); return err },
		"default":        func() error { _, err := sb.ExecDefault(context.Background(), opts...); return err },
		"shell":          func() error { _, err := sb.Shell(context.Background(), "true", opts...); return err },
		"exec-stream":    func() error { _, err := sb.ExecStream(context.Background(), "true", nil, opts...); return err },
		"default-stream": func() error { _, err := sb.ExecDefaultStream(context.Background(), opts...); return err },
		"shell-stream":   func() error { _, err := sb.ShellStream(context.Background(), "true", opts...); return err },
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(); !IsKind(err, ErrUnsupportedOperation) {
				t.Fatalf("err = %v, want ErrUnsupportedOperation", err)
			}
		})
	}
}

func TestExecDetachedRlimitsDoNotUseExecMarker(t *testing.T) {
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating the exec rlimit marker")
	}
	if err := ffi.Load(path); err != nil {
		t.Fatal(err)
	}
	sb := &Sandbox{inner: &ffi.Sandbox{}}
	_, err := sb.ExecDetached(context.Background(), "true", nil,
		WithExecRlimits(Rlimit{Resource: RlimitNofile, Soft: 1, Hard: 2}))
	if IsKind(err, ErrUnsupportedOperation) {
		t.Fatalf("ExecDetached used the exec marker: %v", err)
	}
}
