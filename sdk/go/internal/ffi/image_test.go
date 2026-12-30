package ffi

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime"
	"strings"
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

func TestAnchorCacheDirPreservesParentComponents(t *testing.T) {
	absWithParent := "/work/link/../cache"
	if runtime.GOOS == "windows" {
		absWithParent = `C:\work\link\..\cache`
	}
	gotAbs, err := anchorCacheDir(absWithParent)
	if err != nil {
		t.Fatal(err)
	}
	if gotAbs != absWithParent {
		t.Fatalf("anchorCacheDir(%q) = %q, want %q", absWithParent, gotAbs, absWithParent)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	relWithParent := "link" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "cache"
	gotRel, err := anchorCacheDir(relWithParent)
	if err != nil {
		t.Fatal(err)
	}
	wantRel := wd + string(os.PathSeparator) + relWithParent
	if strings.HasSuffix(wd, string(os.PathSeparator)) {
		wantRel = wd + relWithParent
	}
	if gotRel != wantRel {
		t.Fatalf("anchorCacheDir(%q) = %q, want %q", relWithParent, gotRel, wantRel)
	}
}
