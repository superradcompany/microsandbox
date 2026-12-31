//go:build surface_compat

package ffi

import (
	"context"
	"errors"
	"os"
	"testing"
)

// These tests use an actual older native library in a separate process because
// dlopen is global. Each operation must refuse before touching its handle.

func requireOlderSurfaceLibrary(t *testing.T) {
	t.Helper()
	path := os.Getenv("MSB_OLD_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating the surface-win markers")
	}
	if err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestFsListOwnedAbsentFromOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	if defaultLibrary().hasFsListOwned() {
		t.Fatal("older native library unexpectedly exports msb_fs_list_owned")
	}
}

func TestVolumeFsOpOwnedAbsentFromOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	if defaultLibrary().hasVolumeFsOpOwned() {
		t.Fatal("older native library unexpectedly exports msb_volume_fs_op_owned")
	}
}

func TestVolumeFsStreamsAbsentFromOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	if defaultLibrary().hasVolumeFsStreamSymbols() {
		t.Fatal("older native library unexpectedly exports volume filesystem stream symbols")
	}
}

func TestVolumeFsStreamsRefuseOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	expectUnsupported(t, defaultLibrary().requireVolumeFsStreams())
	ctx := context.Background()
	expectUnsupported(t, func() error {
		_, err := OpenVolumeFsReadStream(ctx, nil, "volume-stream-compat", "file", "file")
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := OpenVolumeFsWriteStream(ctx, nil, "volume-stream-compat", "file", "file")
		return err
	}())
}

func expectUnsupported(t *testing.T, err error) {
	t.Helper()
	var nativeError *Error
	if !errors.As(err, &nativeError) || nativeError.Kind != KindUnsupportedOperation {
		t.Fatalf("operation did not refuse before dispatch: %v", err)
	}
}

func TestExecStdinBytesRefusesOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	encoded := "aGVsbG8="
	opts := ExecOptions{StdinB64: &encoded}
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).Exec(context.Background(), "true", opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecDefault(context.Background(), opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecStream(context.Background(), "true", opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecDefaultStream(context.Background(), opts)
		return err
	}())
}

func TestShellStdinBytesRefusesOlderNativeLibraryBeforeLookup(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	encoded := "aGVsbG8="
	// The old library rejects both configured-shell lookup and fixed stdin
	// bytes; the stdin marker must be the reason reported.
	_, err := (&Sandbox{}).Exec(context.Background(), "true", ExecOptions{StdinB64: &encoded})
	expectUnsupported(t, err)
}

func TestMetricsSampleOptionsRefuseOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	interval := uint64(1000)
	expectUnsupported(t, func() error {
		_, err := CreateSandbox(context.Background(), "surface-win", CreateOptions{MetricsSampleIntervalMs: &interval})
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := CreateSandbox(context.Background(), "surface-win", CreateOptions{DisableMetricsSample: true})
		return err
	}())
}

func TestAttachRlimitsRefuseOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	opts := AttachOptions{Rlimits: []Rlimit{{Resource: "nofile", Soft: 1, Hard: 2}}}
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).Attach(context.Background(), "true", opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).AttachDefault(context.Background(), opts)
		return err
	}())
}

func TestExecRlimitsRefuseOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	opts := ExecOptions{Rlimits: []Rlimit{{Resource: "nofile", Soft: 1, Hard: 2}}}
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).Exec(context.Background(), "true", opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecDefault(context.Background(), opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecStream(context.Background(), "true", opts)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).ExecDefaultStream(context.Background(), opts)
		return err
	}())
}

func TestSandboxRlimitsRefuseOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	opts := CreateOptions{Rlimits: []Rlimit{{Resource: "nofile", Soft: 1, Hard: 2}}}
	_, err := CreateSandbox(context.Background(), "rlimit-compat", opts)
	expectUnsupported(t, err)
}

func TestSandboxRlimitsConnectOrCreateRejectedBeforeMarker(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	opts := CreateOptions{Rlimits: []Rlimit{{Resource: "nofile", Soft: 1, Hard: 2}}}
	_, err := ConnectOrCreateSandbox(context.Background(), "rlimit-compat", opts)
	var nativeError *Error
	if !errors.As(err, &nativeError) || nativeError.Kind != KindInvalidConfig {
		t.Fatalf("err = %v, want KindInvalidConfig before the marker", err)
	}
}

func TestEventRecordingFiltersRefuseOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	filters := []any{EventRecordingFilter{Category: "network", Kind: "secret"}}
	_, err := CreateSandbox(context.Background(), "event-filter-compat", CreateOptions{RecordEvents: &filters})
	expectUnsupported(t, err)
	_, err = RestoreSandbox(context.Background(), "event-filter-compat", RestoreOptions{RecordEvents: &filters})
	expectUnsupported(t, err)
}

func TestHostSecretStoreRefusesOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	ctx := context.Background()
	contextHandle := &Context{}
	expectUnsupported(t, contextHandle.SetSecret("team/api-key", "value"))
	expectUnsupported(t, contextHandle.VerifySecretReference(ctx, "team/api-key"))
	expectUnsupported(t, contextHandle.RemoveSecret("team/api-key"))
	_, err := contextHandle.SecretStoreStatus(ctx)
	expectUnsupported(t, err)
}

func TestSandboxSecretPassthroughRefusesOlderNativeLibrary(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	opts := CreateOptions{AllowSecretPlaceholdersFor: []string{"api.anthropic.com"}}
	_, err := CreateSandbox(context.Background(), "secret-passthrough-compat", opts)
	expectUnsupported(t, err)
}

func TestFsHandlesRefuseOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).FsOpenFile(context.Background(), "/tmp/x", FsOpenOptions{})
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&Sandbox{}).FsOpenDir(context.Background(), "/tmp/x")
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&FsHandleHandle{}).Stat(context.Background())
		return err
	}())
}

func TestFsHandleIORefusesOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	expectUnsupported(t, func() error {
		_, err := (&FsHandleHandle{}).ReadAt(context.Background(), 0, nil)
		return err
	}())
	expectUnsupported(t, func() error {
		return (&FsHandleHandle{}).WriteAt(context.Background(), 0, []byte("x"))
	}())
}

func TestFsHandleStreamsRefuseOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	expectUnsupported(t, func() error {
		_, err := (&FsHandleHandle{}).ReadStreamAt(context.Background(), 0, nil)
		return err
	}())
	expectUnsupported(t, func() error {
		_, err := (&FsHandleHandle{}).WriteStreamAt(context.Background(), 0, nil)
		return err
	}())
}

func TestFsHandleDirReadsRefuseOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	expectUnsupported(t, func() error {
		_, err := (&FsHandleHandle{}).ReadDir(context.Background(), nil)
		return err
	}())
}

func TestFsSetStatRefusesOlderNativeLibraryBeforeDispatch(t *testing.T) {
	requireOlderSurfaceLibrary(t)
	mode := uint32(0o640)
	attrs := FsSetAttrs{Mode: &mode}
	expectUnsupported(t, func() error {
		return (&Sandbox{}).FsSetStat(context.Background(), "/tmp/x", true, attrs)
	}())
	expectUnsupported(t, func() error {
		return (&FsHandleHandle{}).SetStat(context.Background(), attrs)
	}())
}

// The positive side: a current native library exposes every optional surface
// marker asserted below.
func TestSurfaceMarkersPresentInCurrentNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_CURRENT_SURFACE_NATIVE")
	if path == "" {
		t.Skip("requires a current native library")
	}
	if err := Load(path); err != nil {
		t.Fatal(err)
	}
	// Load is process-global. An earlier test that loaded the older library
	// would make every marker assertion here pass against the wrong one.
	if loadedPath != "" && loadedPath != path {
		t.Skipf("native library already loaded from %s; run this check in a fresh process to verify %s", loadedPath, path)
	}
	library := defaultLibrary()
	if err := library.requireExecStdinBytes(); err != nil {
		t.Errorf("exec stdin marker missing: %v", err)
	}
	if err := library.requireMetricsSampleOptions(); err != nil {
		t.Errorf("metrics sample marker missing: %v", err)
	}
	if err := library.requireAttachRlimits(); err != nil {
		t.Errorf("attach rlimit marker missing: %v", err)
	}
	if err := library.requireExecRlimits(); err != nil {
		t.Errorf("exec rlimit marker missing: %v", err)
	}
	if err := library.requireSandboxRlimits(); err != nil {
		t.Errorf("sandbox rlimit marker missing: %v", err)
	}
	if err := library.RequireEventRecording(); err != nil {
		t.Errorf("event recording filters marker missing: %v", err)
	}
	if err := library.CheckSandboxSecretPassthrough([]string{"api.anthropic.com"}); err != nil {
		t.Errorf("sandbox secret passthrough marker missing: %v", err)
	}
	if err := library.requireFsHandles(); err != nil {
		t.Errorf("fs handles marker missing: %v", err)
	}
	if err := library.requireFsHandleIO(); err != nil {
		t.Errorf("fs handle IO marker missing: %v", err)
	}
	if err := library.requireFsHandleStreams(); err != nil {
		t.Errorf("fs handle streams marker missing: %v", err)
	}
	if err := library.requireFsHandleDirReads(); err != nil {
		t.Errorf("fs handle directory reads marker missing: %v", err)
	}
	if err := library.requireFsSetStat(); err != nil {
		t.Errorf("fs set-stat marker missing: %v", err)
	}
	if !library.hasFsListOwned() {
		t.Error("msb_fs_list_owned symbol missing from current native library")
	}
	if !library.hasVolumeFsOpOwned() {
		t.Error("msb_volume_fs_op_owned symbol missing from current native library")
	}
	if err := library.requireVolumeFsStreams(); err != nil {
		t.Errorf("volume fs streams marker missing: %v", err)
	}
	if !library.hasVolumeFsStreamSymbols() {
		t.Error("volume fs stream symbols missing from current native library")
	}
	if err := library.requireHostSecretStore(); err != nil {
		t.Errorf("host secret-store marker missing: %v", err)
	}
}
