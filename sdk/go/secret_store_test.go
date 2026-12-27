package microsandbox

import "testing"

func TestSecretStoreEnumsMatchNativeWireValues(t *testing.T) {
	if SecretStoreModeKeyring != "keyring" || SecretStoreModeFile != "file" {
		t.Fatalf("modes = %q, %q", SecretStoreModeKeyring, SecretStoreModeFile)
	}
	if SecretStoreSourceDefault != "default" ||
		SecretStoreSourceUserConfig != "user_config" ||
		SecretStoreSourceEnv != "env" ||
		SecretStoreSourceManagedConfig != "managed_config" {
		t.Fatal("source constants do not match the native wire values")
	}
}

func TestSecretStoreStatusIsManaged(t *testing.T) {
	if !(SecretStoreStatus{Source: SecretStoreSourceManagedConfig}).IsManaged() {
		t.Fatal("managed_config did not report managed")
	}
	if (SecretStoreStatus{Source: SecretStoreSourceUserConfig}).IsManaged() {
		t.Fatal("user_config reported managed")
	}
}
