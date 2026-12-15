package ffi

/*
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include "provider.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"unsafe"
)

// SecretStoreStatus is the native host secret-store configuration report.
type SecretStoreStatus struct {
	Mode       string `json:"mode"`
	Source     string `json:"source"`
	SourcePath string `json:"source_path"`
	FileDir    string `json:"file_dir"`
}

const managedSecretReferencePrefix = "msb-managed/"

// validateSecretReference rejects references that cannot cross the C-string
// boundary or that belong to the SDK-managed namespace.
func validateSecretReference(reference string) error {
	if reference == "" {
		return &Error{Kind: KindInvalidConfig, Message: "secret store reference must not be empty"}
	}
	// NUL cannot survive a NUL-terminated C string, so refuse it before dispatch
	// instead of letting the native side see a truncated reference.
	if strings.Contains(reference, "\x00") {
		return &Error{Kind: KindInvalidConfig, Message: "secret store reference must not contain a null byte"}
	}
	if strings.HasPrefix(reference, managedSecretReferencePrefix) {
		return &Error{
			Kind:    KindInvalidConfig,
			Message: fmt.Sprintf("secret store reference %q cannot use the reserved `%s` prefix", reference, managedSecretReferencePrefix),
		}
	}
	return nil
}

// validateSecretEntry validates a reference/value pair. Values may contain NUL
// because they cross the native boundary with an explicit length.
func validateSecretEntry(reference, value string) error {
	if err := validateSecretReference(reference); err != nil {
		return err
	}
	if value == "" {
		return &Error{Kind: KindInvalidConfig, Message: "secret store value must not be empty"}
	}
	return nil
}

func decodeSecretStoreStatus(raw string) (*SecretStoreStatus, error) {
	var status SecretStoreStatus
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		return nil, fmt.Errorf("parse secret store status: %w", err)
	}
	return &status, nil
}

func (library *Library) requireHostSecretStore() error {
	if !bool(C.provider_has_host_secret_store(library.table)) {
		return &Error{
			Kind:    KindUnsupportedOperation,
			Message: "host secret-store administration requires an updated microsandbox native library",
		}
	}
	return nil
}

// RequireHostSecretStore refuses host secret-store work on a native library
// that predates the capability marker.
func (library *Library) RequireHostSecretStore() error {
	if err := library.ensureLoaded(); err != nil {
		return err
	}
	return library.requireHostSecretStore()
}

// SecretStoreStatus reports the bound context's host secret-store backend
// without accessing the store or creating its directory.
func (c *Context) SecretStoreStatus(ctx context.Context) (*SecretStoreStatus, error) {
	library := c.lib()
	if err := library.ensureLoaded(); err != nil {
		return nil, err
	}
	if err := library.requireHostSecretStore(); err != nil {
		return nil, err
	}
	out, err := library.call(ctx, func(id C.uint64_t, buf *C.uint8_t, size C.size_t) *C.char {
		return C.provider_call_msb_secret_store_status(library.table, id, C.uint64_t(c.handle), buf, size)
	})
	runtime.KeepAlive(c)
	if err != nil {
		return nil, err
	}
	return decodeSecretStoreStatus(out)
}

// VerifySecretReference checks a user-owned reference without accessing the
// backing store.
func (c *Context) VerifySecretReference(ctx context.Context, reference string) error {
	if err := validateSecretReference(reference); err != nil {
		return err
	}
	library := c.lib()
	if err := library.ensureLoaded(); err != nil {
		return err
	}
	if err := library.requireHostSecretStore(); err != nil {
		return err
	}
	cReference := C.CString(reference)
	defer C.free(unsafe.Pointer(cReference))
	_, err := library.call(ctx, func(id C.uint64_t, buf *C.uint8_t, size C.size_t) *C.char {
		return C.provider_call_msb_secret_store_verify(library.table, id, C.uint64_t(c.handle), cReference, buf, size)
	})
	runtime.KeepAlive(c)
	return err
}

// SetSecret stores or replaces a user-owned secret in the bound context's host
// store. The value crosses the boundary with an explicit length so embedded NUL
// bytes are preserved.
func (c *Context) SetSecret(ctx context.Context, reference, value string) error {
	if err := validateSecretEntry(reference, value); err != nil {
		return err
	}
	library := c.lib()
	if err := library.ensureLoaded(); err != nil {
		return err
	}
	if err := library.requireHostSecretStore(); err != nil {
		return err
	}
	cReference := C.CString(reference)
	defer C.free(unsafe.Pointer(cReference))
	cValue := C.CBytes([]byte(value))
	defer C.free(cValue)
	_, err := library.call(ctx, func(id C.uint64_t, buf *C.uint8_t, size C.size_t) *C.char {
		return C.provider_call_msb_secret_store_set(
			library.table, id, C.uint64_t(c.handle), cReference, (*C.uint8_t)(cValue), C.size_t(len(value)), buf, size,
		)
	})
	runtime.KeepAlive(c)
	return err
}

// RemoveSecret removes a user-owned secret from the bound context's host store.
// Removing a missing reference succeeds.
func (c *Context) RemoveSecret(ctx context.Context, reference string) error {
	if err := validateSecretReference(reference); err != nil {
		return err
	}
	library := c.lib()
	if err := library.ensureLoaded(); err != nil {
		return err
	}
	if err := library.requireHostSecretStore(); err != nil {
		return err
	}
	cReference := C.CString(reference)
	defer C.free(unsafe.Pointer(cReference))
	_, err := library.call(ctx, func(id C.uint64_t, buf *C.uint8_t, size C.size_t) *C.char {
		return C.provider_call_msb_secret_store_remove(library.table, id, C.uint64_t(c.handle), cReference, buf, size)
	})
	runtime.KeepAlive(c)
	return err
}
