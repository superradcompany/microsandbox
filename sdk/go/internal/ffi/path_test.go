package ffi

import "testing"

func TestCStringPathRejectsEmbeddedNUL(t *testing.T) {
	// C.CString stops at NUL, so accepting this path would make the native
	// side open or modify the "/tmp/data" prefix instead.
	_, err := cStringPath("fs_open_file", "/tmp/data\x00suffix")
	if err == nil {
		t.Fatal("cStringPath accepted a path containing NUL")
	}
	native, ok := err.(*Error)
	if !ok || native.Kind != KindInvalidArgument {
		t.Fatalf("error = %#v, want KindInvalidArgument", err)
	}
}
