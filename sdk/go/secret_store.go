package microsandbox

import (
	"context"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// SecretStoreMode identifies the active host secret-store backend.
type SecretStoreMode string

const (
	// SecretStoreModeKeyring uses the OS credential store.
	SecretStoreModeKeyring SecretStoreMode = "keyring"
	// SecretStoreModeFile uses the owner-private file store under <home>/secrets.
	SecretStoreModeFile SecretStoreMode = "file"
)

// SecretStoreSource identifies the configuration layer that selected the active
// host secret-store backend.
type SecretStoreSource string

const (
	// SecretStoreSourceDefault is the built-in keyring default.
	SecretStoreSourceDefault SecretStoreSource = "default"
	// SecretStoreSourceUserConfig is the user configuration file.
	SecretStoreSourceUserConfig SecretStoreSource = "user_config"
	// SecretStoreSourceEnv is the MSB_SECRET_STORE environment variable.
	SecretStoreSourceEnv SecretStoreSource = "env"
	// SecretStoreSourceManagedConfig is the system-wide managed policy.
	SecretStoreSourceManagedConfig SecretStoreSource = "managed_config"
)

// SecretStoreStatus reports the active host secret-store backend and where its
// selection came from. SourcePath is set only for config-file sources.
type SecretStoreStatus struct {
	Mode       SecretStoreMode
	Source     SecretStoreSource
	SourcePath string
	FileDir    string
}

// IsManaged reports whether managed policy enforces this selection.
func (s SecretStoreStatus) IsManaged() bool {
	return s.Source == SecretStoreSourceManagedConfig
}

// HostSecretStore administers user-owned entries in one local context's host
// secret store. Obtain it from LocalContext.Secrets or SecretLocal.
type HostSecretStore struct {
	context *ffi.Context
}

// Secrets binds host secret-store administration to this local context.
func (c *LocalContext) Secrets() *HostSecretStore {
	return &HostSecretStore{context: c.nativeContext()}
}

// Status reports the active backend and where its selection came from.
func (s *HostSecretStore) Status() (*SecretStoreStatus, error) {
	native, err := s.bound()
	if err != nil {
		return nil, err
	}
	status, err := native.SecretStoreStatus(context.Background())
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &SecretStoreStatus{
		Mode:       SecretStoreMode(status.Mode),
		Source:     SecretStoreSource(status.Source),
		SourcePath: status.SourcePath,
		FileDir:    status.FileDir,
	}, nil
}

// Verify validates a user-owned reference without accessing the store.
func (s *HostSecretStore) Verify(reference string) error {
	native, err := s.bound()
	if err != nil {
		return err
	}
	return wrapFFI(native.VerifySecretReference(context.Background(), reference))
}

// Set stores or replaces a user-owned secret.
func (s *HostSecretStore) Set(reference, value string) error {
	native, err := s.bound()
	if err != nil {
		return err
	}
	return wrapFFI(native.SetSecret(context.Background(), reference, value))
}

// Remove removes a user-owned secret. Removing a missing reference succeeds.
func (s *HostSecretStore) Remove(reference string) error {
	native, err := s.bound()
	if err != nil {
		return err
	}
	return wrapFFI(native.RemoveSecret(context.Background(), reference))
}

// bound returns the native context or a typed error when this store is nil or
// was built from an uninitialized local context.
func (s *HostSecretStore) bound() (*ffi.Context, error) {
	if s == nil || s.context == nil {
		return nil, &Error{Kind: ErrInvalidConfig, Message: "host secret store is not bound to a local context"}
	}
	return s.context, nil
}
