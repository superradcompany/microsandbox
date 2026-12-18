//go:build image_prune_compat

package ffi

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Run in a separate process against an actual older native library.
func TestImagePruneOptionsWithOlderNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_OLD_IMAGE_PRUNE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating msb_image_prune_with_options")
	}

	home := t.TempDir()
	t.Setenv("MSB_HOME", home)
	t.Setenv("MSB_CONFIG_PATH", filepath.Join(home, "config.json"))
	t.Setenv("MSB_BACKEND", "local")
	t.Setenv("MSB_PROFILE", "")

	if err := Load(path); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	_, err := ImagePruneWithOptions(ctx, ImagePruneOptions{DanglingOnly: true})
	var nativeError *Error
	if !errors.As(err, &nativeError) || nativeError.Kind != KindUnsupportedOperation {
		t.Fatalf("old-native call did not refuse before dispatch: %v", err)
	}

	_, err = ImagePruneWithOptions(ctx, ImagePruneOptions{CacheDir: filepath.Join(home, "orgs", "org-a")})
	if !errors.As(err, &nativeError) || nativeError.Kind != KindUnsupportedOperation {
		t.Fatalf("old-native cache_dir call did not refuse before dispatch: %v", err)
	}

	report, err := ImagePruneWithOptions(ctx, ImagePruneOptions{DanglingOnly: false})
	if err != nil {
		t.Fatalf("old-native default prune failed: %v", err)
	}
	if report == nil || report.ImageRefsRemoved != 0 {
		t.Fatalf("unexpected default prune report from empty home: %+v", report)
	}
}
