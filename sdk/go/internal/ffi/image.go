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
		if !filepath.IsAbs(options.CacheDir) {
			wd, err := os.Getwd()
			if err != nil {
				return nil, fmt.Errorf("resolve working directory for cache_dir: %w", err)
			}
			// Prepend cwd without cleaning `..` across symlink components.
			options.CacheDir = wd + string(os.PathSeparator) + options.CacheDir
		}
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
