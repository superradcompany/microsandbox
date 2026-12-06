//go:build image_prune_compat

package ffi

import (
	"context"
	"errors"
	"os"
	"testing"
)

// Run in a separate process against an actual older native library. Loading it
// must succeed; dangling-only must refuse before dispatching the existing symbol.
func TestImagePruneDanglingRefusesOlderNativeLibrary(t *testing.T) {
	path := os.Getenv("MSB_OLD_IMAGE_PRUNE_NATIVE")
	if path == "" {
		t.Skip("requires a native library predating msb_image_prune_with_options")
	}
	if err := Load(path); err != nil {
		t.Fatal(err)
	}
	_, err := ImagePruneWithOptions(context.Background(), ImagePruneOptions{DanglingOnly: true})
	var nativeError *Error
	if !errors.As(err, &nativeError) || nativeError.Kind != KindUnsupportedOperation {
		t.Fatalf("old-native call did not refuse before dispatch: %v", err)
	}
}
