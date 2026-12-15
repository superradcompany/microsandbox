//go:build secret_store_native

package microsandbox

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// Opt in with MSB_SECRET_STORE_NATIVE_LIBRARY pointing at a freshly built native
// library. Each run gets a private home and fresh process, so the file store and
// ambient configuration cannot reach user data.
func TestHostSecretStoreNative(t *testing.T) {
	library := os.Getenv("MSB_SECRET_STORE_NATIVE_LIBRARY")
	if library == "" {
		t.Skip("requires a native library via MSB_SECRET_STORE_NATIVE_LIBRARY")
	}
	if os.Getenv("MSB_SECRET_STORE_NATIVE_CHILD") != "1" {
		home := t.TempDir()
		child := exec.Command(os.Args[0], "-test.run=^TestHostSecretStoreNative$", "-test.count=1")
		for _, entry := range os.Environ() {
			key, _, _ := strings.Cut(entry, "=")
			switch key {
			case "MSB_HOME", "MSB_CONFIG_PATH", "MSB_BACKEND", "MSB_PROFILE", "MSB_SECRET_STORE", "MSB_API_KEY", "MSB_API_URL":
				continue
			}
			child.Env = append(child.Env, entry)
		}
		child.Env = append(child.Env,
			"MSB_HOME="+home,
			"MSB_CONFIG_PATH="+filepath.Join(home, "test-config.json"),
			"MSB_BACKEND=local",
			"MSB_SECRET_STORE=file",
			"MSB_SECRET_STORE_NATIVE_CHILD=1",
		)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("native host secret store: %v\n%s", err, output)
		}
		return
	}
	if err := ffi.Load(library); err != nil {
		t.Fatal(err)
	}
	home := os.Getenv("MSB_HOME")

	t.Run("status and lifecycle", func(t *testing.T) {
		store, err := SecretLocal()
		if err != nil {
			t.Fatal(err)
		}
		status, err := store.Status()
		if err != nil {
			t.Fatal(err)
		}
		if status.Mode != SecretStoreModeFile ||
			status.Source != SecretStoreSourceEnv ||
			status.SourcePath != "" ||
			status.FileDir != filepath.Join(home, "secrets") ||
			status.IsManaged() {
			t.Fatalf("unexpected status: %+v", status)
		}
		if _, err := os.Stat(filepath.Join(home, "secrets")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("status created the file store: %v", err)
		}
		if err := store.Set("team/api-key", "value-a"); err != nil {
			t.Fatal(err)
		}
		if err := store.Verify("team/api-key"); err != nil {
			t.Fatal(err)
		}
		for _, reference := range []string{"", "bad\x00reference", "msb-managed/cat/owner/entry"} {
			if err := store.Verify(reference); !IsKind(err, ErrInvalidConfig) {
				t.Fatalf("Verify(%q) = %v, want ErrInvalidConfig", reference, err)
			}
		}
		for _, entry := range []struct{ reference, value string }{
			{"", "value"},
			{"bad\x00reference", "value"},
			{"msb-managed/cat/owner/entry", "value"},
			{"team/api-key", ""},
		} {
			if err := store.Set(entry.reference, entry.value); !IsKind(err, ErrInvalidConfig) {
				t.Fatalf("Set(%q, %q) = %v, want ErrInvalidConfig", entry.reference, entry.value, err)
			}
		}
		const sentinel = "sensitive-value"
		if err := store.Set("msb-managed/cat/owner/entry", sentinel); err == nil {
			t.Fatal("reserved reference was accepted")
		} else if strings.Contains(err.Error(), sentinel) {
			t.Fatalf("error leaked the secret value: %v", err)
		}
		if err := store.Remove("team/missing"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("context isolation", func(t *testing.T) {
		homeB := t.TempDir()
		contextA, err := NewLocalContext(LocalOptions{Home: home})
		if err != nil {
			t.Fatal(err)
		}
		contextB, err := NewLocalContext(LocalOptions{Home: homeB})
		if err != nil {
			t.Fatal(err)
		}
		if err := contextA.Secrets().Set("team/api-key", "value-a"); err != nil {
			t.Fatal(err)
		}
		if err := contextB.Secrets().Set("team/api-key", "value-b"); err != nil {
			t.Fatal(err)
		}
		for _, entry := range []struct {
			home string
			want []byte
		}{
			{home, []byte("value-a")},
			{homeB, []byte("value-b")},
		} {
			values := readUserSecretFiles(t, entry.home)
			if len(values) != 1 || !bytes.Equal(values[0], entry.want) {
				t.Fatalf("%s stored %q, want %q", entry.home, values, entry.want)
			}
		}
	})

	t.Run("nul value", func(t *testing.T) {
		nulHome := t.TempDir()
		context, err := NewLocalContext(LocalOptions{Home: nulHome})
		if err != nil {
			t.Fatal(err)
		}
		if err := context.Secrets().Set("team/nul", "a\x00b"); err != nil {
			t.Fatal(err)
		}
		values := readUserSecretFiles(t, nulHome)
		if len(values) != 1 || !bytes.Equal(values[0], []byte("a\x00b")) {
			t.Fatalf("stored %q, want %q", values, []byte("a\x00b"))
		}
	})

	t.Run("ambient remote selection", func(t *testing.T) {
		t.Setenv("MSB_BACKEND", "remote")
		t.Setenv("MSB_API_KEY", "unused")
		store, err := SecretLocal()
		if err != nil {
			t.Fatal(err)
		}
		status, err := store.Status()
		if err != nil {
			t.Fatal(err)
		}
		if status.Mode != SecretStoreModeFile {
			t.Fatalf("mode = %q, want file", status.Mode)
		}
	})

	t.Run("config-file provenance", func(t *testing.T) {
		t.Setenv("MSB_SECRET_STORE", "")
		cfgHome := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(cfgPath, []byte(`{"secrets":{"store":"file"}}`), 0600); err != nil {
			t.Fatal(err)
		}
		context, err := NewLocalContext(LocalOptions{Home: cfgHome, ConfigPath: cfgPath})
		if err != nil {
			t.Fatal(err)
		}
		status, err := context.Secrets().Status()
		if err != nil {
			t.Fatal(err)
		}
		if status.Mode != SecretStoreModeFile ||
			status.Source != SecretStoreSourceUserConfig ||
			status.SourcePath != cfgPath ||
			status.FileDir != filepath.Join(cfgHome, "secrets") {
			t.Fatalf("unexpected config-file status: %+v", status)
		}
	})
}

func readUserSecretFiles(t *testing.T, home string) [][]byte {
	t.Helper()
	dir := filepath.Join(home, "secrets", "user")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var values [][]byte
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		values = append(values, data)
	}
	return values
}
