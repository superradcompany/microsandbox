package ffi

/*
#include "provider.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdbool.h>
bool provider_has_msb_image_prune_with_options(msb_library *library);
bool provider_has_msb_image_prune_supports_cache_dir(msb_library *library);
char * provider_call_msb_image_prune_with_options(msb_library *library, uint64_t cancel_id, const char *options_json, uint8_t *buf, size_t buf_len);
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"
)

// ImagePruneOptions selects a narrower prune mode.
type ImagePruneOptions struct {
	// DanglingOnly removes only manifests with no image reference and no
	// sandbox or snapshot pin. It never removes an image reference.
	DanglingOnly bool `json:"dangling_only"`
	// CacheDir targets an optional isolated OCI image cache directory instead
	// of the default global cache.
	CacheDir string `json:"cache_dir,omitempty"`
}

// ImagePruneWithOptions removes cached image data under the requested mode.
func ImagePruneWithOptions(ctx context.Context, options ImagePruneOptions) (*ImagePruneReportInfo, error) {
	return defaultLibrary().ImagePruneWithOptions(ctx, options)
}

// ImagePruneWithOptions removes cached image data under the requested mode.
// Dangling-only requires a native SDK that provides
// msb_image_prune_with_options and is refused before dispatch otherwise.
func (library *Library) ImagePruneWithOptions(ctx context.Context, options ImagePruneOptions) (*ImagePruneReportInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !options.DanglingOnly && options.CacheDir == "" {
		return library.ImagePrune(ctx)
	}

	if err := library.ensureLoaded(); err != nil {
		return nil, err
	}
	if !bool(C.provider_has_msb_image_prune_with_options(library.table)) {
		return nil, &Error{Kind: KindUnsupportedOperation, Message: "native SDK does not support image prune options; update the native SDK"}
	}
	if options.CacheDir != "" {
		if !bool(C.provider_has_msb_image_prune_supports_cache_dir(library.table)) {
			return nil, &Error{Kind: KindUnsupportedOperation, Message: "native SDK does not support cache_dir image pruning; update the native SDK"}
		}
		anchored, err := anchorCacheDir(options.CacheDir)
		if err != nil {
			return nil, fmt.Errorf("resolve cache_dir: %w", err)
		}
		options.CacheDir = anchored
	}
	payload, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	cOptions := C.CString(string(payload))
	defer C.free(unsafe.Pointer(cOptions))
	out, err := library.call(ctx, func(cancelID C.uint64_t, buf *C.uint8_t, bufLen C.size_t) *C.char {
		return C.provider_call_msb_image_prune_with_options(library.table, cancelID, cOptions, buf, bufLen)
	})
	if err != nil {
		return nil, err
	}
	var info ImagePruneReportInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return nil, fmt.Errorf("parse image_prune_with_options: %w", err)
	}
	return &info, nil
}

// anchorCacheDir converts a relative, drive-relative, or root-relative cache
// path into an absolute path without collapsing `..` components, preserving
// symlink traversal semantics for native cache-path checks.
func anchorCacheDir(dir string) (string, error) {
	if filepath.IsAbs(dir) {
		return dir, nil
	}
	if runtime.GOOS == "windows" {
		if vol := filepath.VolumeName(dir); vol != "" {
			driveDir, err := filepath.Abs(vol)
			if err != nil {
				return "", err
			}
			rest := dir[len(vol):]
			if strings.HasSuffix(driveDir, string(os.PathSeparator)) {
				return driveDir + rest, nil
			}
			return driveDir + string(os.PathSeparator) + rest, nil
		}
		if strings.HasPrefix(dir, `\`) || strings.HasPrefix(dir, `/`) {
			wd, err := os.Getwd()
			if err != nil {
				return "", err
			}
			return filepath.VolumeName(wd) + dir, nil
		}
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(wd, string(os.PathSeparator)) {
		return wd + dir, nil
	}
	return wd + string(os.PathSeparator) + dir, nil
}
