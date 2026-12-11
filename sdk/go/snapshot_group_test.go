package microsandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Legacy producers remain usable, but cannot promise the retained identity needed
// by the new spawn/removal operations. Refuse before loading or dispatching native code.
func TestCheckpointWithoutReceiverReportsUnsupported(t *testing.T) {
	checkpoint := &Checkpoint{}
	_, spawnErr := checkpoint.SpawnSandbox(context.Background(), "unused")
	_, removeErr := checkpoint.Remove(context.Background())
	for _, err := range []error{spawnErr, removeErr} {
		var unsupported *Error
		if !errors.As(err, &unsupported) || unsupported.Kind != ErrUnsupportedOperation {
			t.Fatalf("expected unsupported operation, got %v", err)
		}
	}
}

// Invalid option multiplicity must fail before loading a native library or publishing a group.
func TestSnapshotLoadRejectsMultipleOptions(t *testing.T) {
	_, err := (&Snapshots{}).Load(context.Background(), "history", nil, SnapshotImportOptions{}, SnapshotImportOptions{})
	if err == nil || err.Error() != "snapshot load accepts at most one options value" {
		t.Fatalf("expected option validation, got %v", err)
	}
}

func testHistories(t *testing.T) *Snapshots {
	t.Helper()
	selected, err := configuredContext()
	if err != nil {
		t.Fatal(err)
	}
	return selected.Snapshots()
}

func TestGroupImportRetainsCallerDirectory(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	files := []string{"nested/../delta.msb"}
	options := SnapshotImportOptions{Dest: "output", Base: "history"}
	resolved, opts, dir, err := prepareGroupImportPaths(files, options)
	if err != nil || dir != cwd || resolved[0] != files[0] || opts != options {
		t.Fatalf("relative inputs changed: %q, %+v, %q, %v", resolved, opts, dir, err)
	}
	absolute := filepath.Join(cwd, "delta.msb")
	_, _, dir, err = prepareGroupImportPaths([]string{absolute}, SnapshotImportOptions{})
	if err != nil || dir != "" {
		t.Fatalf("absolute import depended on cwd: %q, %v", dir, err)
	}
}

func TestCaptureDirectoryAnchorsRelativeInput(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	input := "target"
	if filepath.Separator == '/' {
		input = "link/../target"
	}
	got, err := anchorSnapshotDirectory(input)
	if err != nil {
		t.Fatal(err)
	}
	if got != cwd+string(os.PathSeparator)+input {
		t.Fatalf("capture directory changed: %q", got)
	}
	if empty, err := anchorSnapshotDirectory(""); err != nil || empty != "" {
		t.Fatalf("default directory: %q, %v", empty, err)
	}
}

func TestSnapshotGroupInfoUnmarshalMixedSandboxID(t *testing.T) {
	var local SnapshotGroupInfo
	if err := json.Unmarshal([]byte(`{
		"name":"app",
		"path":"/store/app",
		"head":null,
		"checkpoint_count":2,
		"source":{
			"database_uuid":"12345678-1234-4234-8234-123456789012",
			"sandbox_id":19,
			"recorded_name":"web",
			"current_name":"web",
			"status":"available"
		}
	}`), &local); err != nil {
		t.Fatalf("numeric sandbox_id failed: %v", err)
	}
	if local.Source == nil || local.Source.SandboxID == nil || *local.Source.SandboxID != "19" {
		t.Fatalf("unexpected local source: %+v", local.Source)
	}

	var remote SnapshotGroupInfo
	if err := json.Unmarshal([]byte(`{
		"name":"app",
		"path":null,
		"head":"snap_0123456789abcdef0123456789abcdef",
		"checkpoint_count":1,
		"source":{
			"database_uuid":null,
			"sandbox_id":"00000000-0000-0000-0000-000000000010",
			"recorded_name":"web",
			"current_name":"web",
			"status":"available"
		}
	}`), &remote); err != nil {
		t.Fatalf("string sandbox_id failed: %v", err)
	}
	if remote.Path != nil || remote.Source == nil || remote.Source.DatabaseUUID != nil ||
		remote.Source.SandboxID == nil || *remote.Source.SandboxID != "00000000-0000-0000-0000-000000000010" {
		t.Fatalf("unexpected remote info: %+v", remote)
	}

	var deleted SnapshotGroupInfo
	if err := json.Unmarshal([]byte(`{
		"name":"app",
		"path":null,
		"head":null,
		"checkpoint_count":1,
		"source":{
			"database_uuid":null,
			"sandbox_id":null,
			"recorded_name":"web",
			"current_name":null,
			"status":"missing_sandbox"
		}
	}`), &deleted); err != nil {
		t.Fatalf("null sandbox_id failed: %v", err)
	}
	if deleted.Source == nil || deleted.Source.SandboxID != nil {
		t.Fatalf("unexpected deleted source: %+v", deleted.Source)
	}

	for _, bad := range []string{
		`{"database_uuid":"cat","sandbox_id":"","recorded_name":"web","current_name":"web","status":"available"}`,
		`{"database_uuid":"cat","sandbox_id":0,"recorded_name":"web","current_name":"web","status":"available"}`,
		`{"database_uuid":"cat","sandbox_id":-1,"recorded_name":"web","current_name":"web","status":"available"}`,
		`{"database_uuid":"cat","sandbox_id":1.5,"recorded_name":"web","current_name":"web","status":"available"}`,
		`{"database_uuid":"cat","sandbox_id":2147483648,"recorded_name":"web","current_name":"web","status":"available"}`,
		`{"database_uuid":"cat","sandbox_id":true,"recorded_name":"web","current_name":"web","status":"available"}`,
	} {
		var binding SnapshotSourceBinding
		if err := json.Unmarshal([]byte(bad), &binding); err == nil {
			t.Fatalf("accepted invalid sandbox_id payload %s: %+v", bad, binding)
		}
	}
}
