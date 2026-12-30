package ffi

import (
	"errors"
	"testing"
)

func TestValidateSecretEntry(t *testing.T) {
	if err := validateSecretEntry("team/api-key", "value"); err != nil {
		t.Fatalf("valid entry: %v", err)
	}
	if err := validateSecretEntry("team/api-key", "a\x00b"); err != nil {
		t.Fatalf("NUL in value must be allowed: %v", err)
	}
	for _, reference := range []string{"", "bad\x00reference", "msb-managed/cat/owner/entry"} {
		err := validateSecretEntry(reference, "value")
		var nativeError *Error
		if !errors.As(err, &nativeError) || nativeError.Kind != KindInvalidConfig {
			t.Fatalf("reference %q: err = %v, want KindInvalidConfig", reference, err)
		}
	}
	var nativeError *Error
	if err := validateSecretEntry("team/api-key", ""); !errors.As(err, &nativeError) || nativeError.Kind != KindInvalidConfig {
		t.Fatalf("empty value: err = %v, want KindInvalidConfig", err)
	}
}

func TestDecodeSecretStoreStatus(t *testing.T) {
	status, err := decodeSecretStoreStatus(`{"mode":"file","source":"env","file_dir":"/home/x/secrets"}`)
	if err != nil || status.Mode != "file" || status.Source != "env" || status.FileDir != "/home/x/secrets" || status.SourcePath != "" {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	status, err = decodeSecretStoreStatus(`{"mode":"keyring","source":"managed_config","source_path":"/etc/managed.json"}`)
	if err != nil || status.Mode != "keyring" || status.Source != "managed_config" || status.SourcePath != "/etc/managed.json" || status.FileDir != "" {
		t.Fatalf("status = %+v, err = %v", status, err)
	}
	if _, err := decodeSecretStoreStatus("not json"); err == nil {
		t.Fatal("invalid status JSON was accepted")
	}
}
