package ffi

import "testing"

// TestDirLimitArgsMapsOptionalLimit pins the nil-vs-zero mapping: a nil limit
// asks for the guest default, while a supplied zero is passed through rather
// than rewritten.
func TestDirLimitArgsMapsOptionalLimit(t *testing.T) {
	zero := uint32(0)
	bounded := uint32(7)

	tests := []struct {
		name      string
		limit     *uint32
		wantHas   bool
		wantLimit uint32
	}{
		{name: "nil is the guest default", limit: nil, wantHas: false, wantLimit: 0},
		{name: "zero is passed through", limit: &zero, wantHas: true, wantLimit: 0},
		{name: "nonzero limit", limit: &bounded, wantHas: true, wantLimit: 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hasLimit, limit := dirLimitArgs(tt.limit)
			if bool(hasLimit) != tt.wantHas || uint32(limit) != tt.wantLimit {
				t.Fatalf("dirLimitArgs = (has_limit=%v, limit=%d), want (has_limit=%v, limit=%d)",
					bool(hasLimit), uint32(limit), tt.wantHas, tt.wantLimit)
			}
		})
	}
}
