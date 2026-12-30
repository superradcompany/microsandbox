//go:build secret_store_native

package microsandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// Opt in with MSB_SECRET_STORE_NATIVE_LIBRARY pointing at a freshly built native
// library. Each run gets a private home and fresh process. Writes require the
// captured store to use the expected temporary file directory.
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
	ambientStore, err := SecretLocal()
	if err != nil {
		t.Fatal(err)
	}
	requireTempFileStore(t, ambientStore, home)

	t.Run("status and lifecycle", func(t *testing.T) {
		store := ambientStore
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
		if err := store.Remove("team/missing"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("backend error omits value", func(t *testing.T) {
		leakHome := t.TempDir()
		// A regular file where the file store needs its base directory forces a
		// backend failure after reference/value validation has already passed.
		if err := os.WriteFile(filepath.Join(leakHome, "secrets"), []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
		context, err := NewLocalContext(LocalOptions{Home: leakHome, ConfigPath: filepath.Join(leakHome, "config.json")})
		if err != nil {
			t.Fatal(err)
		}
		store := context.Secrets()
		requireTempFileStore(t, store, leakHome)

		const sentinel = "synthetic-sentinel-value"
		err = store.Set("team/leak", sentinel)
		if err == nil {
			t.Fatal("file store accepted an entry without its base directory")
		}
		if strings.Contains(err.Error(), sentinel) {
			t.Fatal("store error included the secret value")
		}
	})

	t.Run("remote context refusal", func(t *testing.T) {
		// A remote context captures configuration without dialing. Point MSB_HOME
		// at a fresh directory so the side-effect check cannot see an earlier
		// subtest's local store.
		remoteHome := t.TempDir()
		t.Setenv("MSB_HOME", remoteHome)
		remote, err := NewRemoteContextWithURL("https://example.invalid", "test-key")
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		calls := []struct {
			name string
			call func() error
		}{
			{"status", func() error {
				_, err := remote.inner.SecretStoreStatus(ctx)
				return err
			}},
			{"verify", func() error {
				return remote.inner.VerifySecretReference(ctx, "team/api-key")
			}},
			{"set", func() error {
				return remote.inner.SetSecret("team/api-key", "value")
			}},
			{"remove", func() error {
				return remote.inner.RemoveSecret("team/api-key")
			}},
		}
		for _, call := range calls {
			if err := call.call(); !IsKind(wrapFFI(err), ErrUnsupportedOperation) {
				t.Fatalf("%s on a remote context = %v, want ErrUnsupportedOperation", call.name, err)
			}
		}
		if _, err := os.Stat(filepath.Join(os.Getenv("MSB_HOME"), "secrets")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remote refusal created a local store: %v", err)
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
		storeA, storeB := contextA.Secrets(), contextB.Secrets()
		requireTempFileStore(t, storeA, home)
		requireTempFileStore(t, storeB, homeB)

		if err := storeA.Set("team/api-key", "value-a"); err != nil {
			t.Fatal(err)
		}
		if err := storeB.Set("team/api-key", "value-b"); err != nil {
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
		store := context.Secrets()
		requireTempFileStore(t, store, nulHome)

		if err := store.Set("team/nul", "a\x00b"); err != nil {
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

func requireTempFileStore(t *testing.T, store *HostSecretStore, home string) {
	t.Helper()

	status, err := store.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Mode != SecretStoreModeFile || status.FileDir != filepath.Join(home, "secrets") {
		t.Fatalf("expected a file store in %s, got %+v", home, status)
	}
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
