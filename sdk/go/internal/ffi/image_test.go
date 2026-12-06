package ffi

import (
	"encoding/json"
	"testing"
)

func TestImagePruneOptionsJSONShape(t *testing.T) {
	encoded, err := json.Marshal(ImagePruneOptions{DanglingOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"dangling_only":true}` {
		t.Fatalf("unexpected options JSON: %s", encoded)
	}
}
