package ffi

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func TestImagePruneOptionsJSONShape(t *testing.T) {
	fixture, err := os.ReadFile("../../../../packages/protocol-fixtures/go-image-prune-options.json")
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(ImagePruneOptions{DanglingOnly: true})
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(encoded, bytes.TrimSpace(fixture)) {
		t.Fatalf("options JSON = %s, want %s", encoded, fixture)
	}
}
