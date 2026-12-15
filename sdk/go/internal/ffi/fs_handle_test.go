package ffi

import "testing"

// TestLengthArgsMapsOptionalLength pins the nil-vs-zero mapping: a nil length
// is unbounded, while a supplied zero is a real bound and must reach the native
// side as has_len=true.
func TestLengthArgsMapsOptionalLength(t *testing.T) {
	zero := uint64(0)
	bounded := uint64(7)

	tests := []struct {
		name    string
		length  *uint64
		wantHas bool
		wantLen uint64
	}{
		{name: "nil is unbounded", length: nil, wantHas: false, wantLen: 0},
		{name: "zero is a real bound", length: &zero, wantHas: true, wantLen: 0},
		{name: "nonzero bound", length: &bounded, wantHas: true, wantLen: 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hasLen, length := lengthArgs(tt.length)
			if bool(hasLen) != tt.wantHas || uint64(length) != tt.wantLen {
				t.Fatalf("lengthArgs = (has_len=%v, len=%d), want (has_len=%v, len=%d)",
					bool(hasLen), uint64(length), tt.wantHas, tt.wantLen)
			}
		})
	}
}
