package microsandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// Volume is persistent storage with retained destination and stable identity.
// Create, Get and List return this same type. Garbage collection never deletes storage.
type Volume struct {
	inner     *ffi.PersistentResource
	id        string
	name      string
	path      string
	kind      VolumeKind
	isDefault bool
}

// VolumeInfo is one live backend observation. Unknown usage remains nil.
type VolumeInfo struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Kind          VolumeKind        `json:"kind"`
	IsDefault     bool              `json:"is_default"`
	QuotaMiB      *uint32           `json:"quota_mib"`
	UsedBytes     *uint64           `json:"used_bytes"`
	CapacityBytes *uint64           `json:"capacity_bytes"`
	DiskFormat    *string           `json:"disk_format"`
	DiskFstype    *string           `json:"disk_fstype"`
	Labels        map[string]string `json:"-"`
	CreatedAt     *time.Time        `json:"created_at"`
}

func volumeFromResource(inner *ffi.PersistentResource) (*Volume, error) {
	var captured struct {
		ID        string     `json:"id"`
		Name      string     `json:"name"`
		Path      string     `json:"path"`
		Kind      VolumeKind `json:"kind"`
		IsDefault bool       `json:"is_default"`
	}
	if err := json.Unmarshal(inner.Observation, &captured); err != nil {
		return nil, err
	}
	return &Volume{inner: inner, id: captured.ID, name: captured.Name, path: captured.Path, kind: captured.Kind, isDefault: captured.IsDefault}, nil
}
func (v *Volume) ID() string       { return v.id }
func (v *Volume) Name() string     { return v.name }
func (v *Volume) Path() string     { return v.path }
func (v *Volume) Kind() VolumeKind { return v.kind }
func (v *Volume) IsDefault() bool  { return v.isDefault }
func (v *Volume) Context() Context { return contextFromNative(v.inner.Context()) }
func (v *Volume) FS() *VolumeFs    { return &VolumeFs{root: v.path, resource: v.inner} }
func (v *Volume) Info(ctx context.Context) (*VolumeInfo, error) {
	var result struct {
		VolumeInfo
		LabelPairs [][2]string `json:"labels"`
	}
	if err := v.inner.Operation(ctx, "info", nil, &result); err != nil {
		return nil, wrapFFI(err)
	}
	// Older and current native inspections serialize Rust's variant names.
	switch result.Kind {
	case "Directory":
		result.Kind = VolumeKindDir
	case "Disk":
		result.Kind = VolumeKindDisk
	}
	result.Labels = make(map[string]string, len(result.LabelPairs))
	for _, pair := range result.LabelPairs {
		result.Labels[pair[0]] = pair[1]
	}
	return &result.VolumeInfo, nil
}

// Destroy deletes only the captured identity. A same-name replacement is untouched.
func (v *Volume) Destroy(ctx context.Context) error {
	if v.isDefault {
		return &Error{Kind: ErrUnsupportedOperation, Message: "the default volume cannot be removed"}
	}
	return wrapFFI(v.inner.Operation(ctx, "destroy", nil, nil))
}

// Volumes selects persistent storage operations in one destination.
type Volumes struct{ selected Context }

func VolumeCtx(selected Context) *Volumes { return &Volumes{selected: selected} }
func (v *Volumes) Context() Context       { return v.selected }
func (v *Volumes) operation(ctx context.Context, operation, name string, args any) ([]*Volume, error) {
	destination, err := nativeDestination(v.selected)
	if err != nil {
		return nil, err
	}
	resources, err := destination.Resources(ctx, operation, name, args)
	if err != nil {
		return nil, wrapFFI(err)
	}
	volumes := make([]*Volume, len(resources))
	for i, resource := range resources {
		volumes[i], err = volumeFromResource(resource)
		if err != nil {
			return nil, err
		}
	}
	return volumes, nil
}
func oneVolume(volumes []*Volume, err error) (*Volume, error) {
	if err != nil {
		return nil, err
	}
	if len(volumes) != 1 {
		return nil, fmt.Errorf("native lookup did not return one volume")
	}
	return volumes[0], nil
}
func (v *Volumes) Create(ctx context.Context, name string, opts ...VolumeOption) (*Volume, error) {
	config := VolumeConfig{}
	for _, apply := range opts {
		apply(&config)
	}
	return oneVolume(v.operation(ctx, "volume_create", name, ffi.VolumeCreateOptions{QuotaMiB: config.QuotaMiB, Kind: string(config.Kind), SizeMiB: config.SizeMiB, Labels: config.Labels}))
}
func (v *Volumes) Get(ctx context.Context, name string) (*Volume, error) {
	return oneVolume(v.operation(ctx, "volume_get", name, nil))
}
func (v *Volumes) GetDefault(ctx context.Context) (*Volume, error) {
	return oneVolume(v.operation(ctx, "volume_get_default", "", nil))
}
func (v *Volumes) List(ctx context.Context) ([]*Volume, error) {
	return v.operation(ctx, "volume_list", "", nil)
}
func (v *Volumes) Remove(ctx context.Context, name string) error {
	_, err := v.operation(ctx, "volume_remove", name, nil)
	return err
}

func CreateVolume(ctx context.Context, name string, opts ...VolumeOption) (*Volume, error) {
	selected, err := configuredContext()
	if err != nil {
		return nil, err
	}
	return selected.Volumes().Create(ctx, name, opts...)
}
func GetVolume(ctx context.Context, name string) (*Volume, error) {
	selected, err := configuredContext()
	if err != nil {
		return nil, err
	}
	return selected.Volumes().Get(ctx, name)
}
func GetDefaultVolume(ctx context.Context) (*Volume, error) {
	selected, err := configuredContext()
	if err != nil {
		return nil, err
	}
	return selected.Volumes().GetDefault(ctx)
}
func ListVolumes(ctx context.Context) ([]*Volume, error) {
	selected, err := configuredContext()
	if err != nil {
		return nil, err
	}
	return selected.Volumes().List(ctx)
}
func RemoveVolume(ctx context.Context, name string) error {
	selected, err := configuredContext()
	if err != nil {
		return err
	}
	return selected.Volumes().Remove(ctx, name)
}

// ---------------------------------------------------------------------------
// VolumeFs — direct file operations on a volume
// ---------------------------------------------------------------------------

// VolumeFs provides direct file operations on a volume. Local operations use
// the host directory; Cloud operations use the authenticated Cloud API.
// Obtain via Volume.FS().
//
// All path arguments are relative to the volume root. Paths that would
// escape the root via "..", absolute components, or symlink chains are
// rejected with ErrPathEscape.
type VolumeFs struct {
	resource *ffi.PersistentResource
	root     string
	target   string
}

func volumeFsTarget(info *ffi.VolumeHandleInfo) string {
	if info.ID != nil {
		return "cloud-id:" + *info.ID
	}
	return info.Name
}

// ErrPathEscape is returned when a relative path would resolve outside the
// volume's root directory.
var ErrPathEscape = errors.New("microsandbox: path escapes volume root")

// Root returns the absolute host path of the volume's data directory.
func (fs *VolumeFs) Root() string { return fs.root }

// Read reads the contents of a file relative to the volume root.
func (fs *VolumeFs) Read(ctx context.Context, relPath string) ([]byte, error) {
	var result struct {
		Data string `json:"data_b64"`
	}
	if err := fs.call(ctx, "read", relPath, nil, &result); err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(result.Data)
	if err != nil {
		return nil, fmt.Errorf("microsandbox: decode volume data: %w", err)
	}
	return data, nil
}

// ReadString reads a file and returns its contents as a string.
func (fs *VolumeFs) ReadString(ctx context.Context, relPath string) (string, error) {
	data, err := fs.Read(ctx, relPath)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Write writes data to a file, creating or truncating it.
func (fs *VolumeFs) Write(ctx context.Context, relPath string, data []byte) error {
	return fs.call(ctx, "write", relPath, map[string]any{
		"data_b64": base64.StdEncoding.EncodeToString(data),
	}, nil)
}

// WriteString writes a string to a file.
func (fs *VolumeFs) WriteString(ctx context.Context, relPath, content string) error {
	return fs.Write(ctx, relPath, []byte(content))
}

// Mkdir creates a directory and all missing parents.
func (fs *VolumeFs) Mkdir(ctx context.Context, relPath string) error {
	return fs.call(ctx, "mkdir", relPath, nil, nil)
}

// Remove deletes a file or empty directory.
func (fs *VolumeFs) Remove(ctx context.Context, relPath string) error {
	return fs.call(ctx, "remove", relPath, map[string]any{"recursive": false}, nil)
}

// RemoveAll deletes a path and any children it contains. For local volumes,
// "" and "." delete the volume directory itself, matching os.RemoveAll.
func (fs *VolumeFs) RemoveAll(ctx context.Context, relPath string) error {
	return fs.call(ctx, "remove", relPath, map[string]any{"recursive": true}, nil)
}

// Exists reports whether a file or directory exists at the given path.
func (fs *VolumeFs) Exists(ctx context.Context, relPath string) (bool, error) {
	var result struct {
		Exists bool `json:"exists"`
	}
	err := fs.call(ctx, "exists", relPath, nil, &result)
	return result.Exists, err
}

// List returns the immediate children of a directory in the volume.
// Entry paths are whatever the backend reports; local volumes return
// volume-absolute paths that start with "/".
func (fs *VolumeFs) List(ctx context.Context, relPath string) ([]FsEntry, error) {
	var raw []ffi.FsEntry
	if err := fs.owned(ctx, "list", relPath, &raw); err != nil {
		return nil, err
	}
	entries := make([]FsEntry, len(raw))
	for i, entry := range raw {
		entries[i] = fsEntryFromFFI(entry)
	}
	return entries, nil
}

// Stat returns metadata for a path in the volume. Path is the caller's
// relPath. Local volumes report a final symlink without following it,
// matching the core volume implementation.
func (fs *VolumeFs) Stat(ctx context.Context, relPath string) (*FsStat, error) {
	var raw ffi.FsStat
	if err := fs.owned(ctx, "stat", relPath, &raw); err != nil {
		return nil, err
	}
	return fsStatFromFFI(relPath, &raw), nil
}

// Copy copies one file within the volume. Parent directories for dst are
// created. The destination is overwritten if it exists.
func (fs *VolumeFs) Copy(ctx context.Context, src, dst string) error {
	return fs.twoPath(ctx, "copy", src, dst)
}

// Rename moves a file or directory within the volume. Parent directories for
// dst are created. The volume root cannot be renamed.
func (fs *VolumeFs) Rename(ctx context.Context, src, dst string) error {
	return fs.twoPath(ctx, "rename", src, dst)
}

// ReadStream opens a file for chunked reads. The returned stream must be
// closed when done.
func (fs *VolumeFs) ReadStream(ctx context.Context, relPath string) (*VolumeFsReadStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateVolumeUTF8Path(relPath); err != nil {
		return nil, err
	}
	target := fs.target
	cleanPath := ""
	if fs.root != "" {
		if err := validateVolumePath(relPath); err != nil {
			return nil, err
		}
		target = fs.root
		cleanPath = filepath.Clean(relPath)
	}
	stream, err := ffi.OpenVolumeFsReadStream(ctx, fs.resource, target, relPath, cleanPath)
	if err != nil {
		if fs.root != "" {
			return nil, wrapLocalVolumeError(err, "read_stream", relPath)
		}
		return nil, wrapFFI(err)
	}
	return &VolumeFsReadStream{inner: stream, local: fs.root != "", path: relPath}, nil
}

// WriteStream opens a file for chunked writes, creating parent directories.
// The returned sink must be closed to finalize the write.
func (fs *VolumeFs) WriteStream(ctx context.Context, relPath string) (*VolumeFsWriteSink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateVolumeUTF8Path(relPath); err != nil {
		return nil, err
	}
	target := fs.target
	cleanPath := ""
	if fs.root != "" {
		if err := validateVolumePath(relPath); err != nil {
			return nil, err
		}
		target = fs.root
		cleanPath = filepath.Clean(relPath)
	}
	stream, err := ffi.OpenVolumeFsWriteStream(ctx, fs.resource, target, relPath, cleanPath)
	if err != nil {
		if fs.root != "" {
			return nil, wrapLocalVolumeError(err, "write_stream", relPath)
		}
		return nil, wrapFFI(err)
	}
	return &VolumeFsWriteSink{inner: stream, local: fs.root != "", path: relPath}, nil
}

// VolumeFsReadStream is an open streaming read from a volume file. Obtain via
// VolumeFs.ReadStream. Must be closed with Close when done.
type VolumeFsReadStream struct {
	inner     *ffi.VolumeFsReadStreamHandle
	local     bool
	path      string
	mu        sync.Mutex
	uncertain bool
}

// Recv returns the next chunk of data. Returns nil, nil at EOF.
//
// If ctx cancels while a native read is in flight, the stream offset may have
// already advanced; Recv marks the stream uncertain so subsequent calls refuse
// rather than silently skipping bytes. Close and reopen the stream to retry.
func (s *VolumeFsReadStream) Recv(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	uncertain := s.uncertain
	s.mu.Unlock()
	if uncertain {
		return nil, &Error{
			Kind:    ErrFilesystem,
			Message: "volume read stream state is uncertain after cancellation; close and reopen the stream",
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, wrapVolumeStreamError(err, s.local, "read", s.path)
	}
	chunk, err := s.inner.Recv(ctx)
	if err != nil {
		wrapped := wrapVolumeStreamError(err, s.local, "read", s.path)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsKind(wrapped, ErrCancelled) {
			s.mu.Lock()
			s.uncertain = true
			s.mu.Unlock()
		}
		return nil, wrapped
	}
	return chunk, nil
}

// WriteTo implements io.WriterTo: drains the stream into w using
// context.Background and returns the total bytes written. The caller still
// owns the stream — Close it when done. For ctx-controlled draining, use
// CopyTo.
//
// On a write error, WriteTo returns the partial byte count and the error;
// the underlying read stream is left open so the caller can decide how to
// recover or release it.
func (s *VolumeFsReadStream) WriteTo(w io.Writer) (int64, error) {
	return s.CopyTo(context.Background(), w)
}

// CopyTo drains the stream into w, honouring ctx for per-chunk cancellation.
// The caller still owns the stream — Close it when done.
func (s *VolumeFsReadStream) CopyTo(ctx context.Context, w io.Writer) (int64, error) {
	var total int64
	for {
		chunk, err := s.Recv(ctx)
		if err != nil {
			return total, err
		}
		if chunk == nil {
			return total, nil
		}
		n, err := w.Write(chunk)
		total += int64(n)
		if err != nil {
			return total, err
		}
		if n != len(chunk) {
			return total, io.ErrShortWrite
		}
	}
}

// Close releases the read stream handle. A second call is a no-op.
func (s *VolumeFsReadStream) Close() error {
	return wrapVolumeStreamError(s.inner.Close(), s.local, "close", s.path)
}

// VolumeFsWriteSink is an open streaming write to a volume file. Obtain via
// VolumeFs.WriteStream. Must be closed with Close to finalize the write, or
// released with Abort to discard an unfinalized write without committing a
// partial cloud upload.
type VolumeFsWriteSink struct {
	inner          *ffi.VolumeFsWriteStreamHandle
	local          bool
	path           string
	mu             sync.Mutex
	closed         bool
	aborted        bool
	writeUncertain bool
	closeDone      chan struct{}
	closeErr       error
}

// Write sends a chunk of data to the volume file. Implements io.Writer.
// On local write errors after a partial write, returns the exact number of
// bytes written before the error.
func (s *VolumeFsWriteSink) Write(p []byte) (int, error) {
	return s.writeChunk(context.Background(), p)
}

// WriteCtx sends a chunk of data with explicit context control.
func (s *VolumeFsWriteSink) WriteCtx(ctx context.Context, data []byte) error {
	_, err := s.writeChunk(ctx, data)
	return err
}

func (s *VolumeFsWriteSink) writeChunk(ctx context.Context, data []byte) (int, error) {
	s.mu.Lock()
	if s.closed {
		err := s.closedErrorLocked()
		s.mu.Unlock()
		return 0, err
	}
	if s.closeDone != nil {
		done := s.closeDone
		s.mu.Unlock()
		select {
		case <-done:
			s.mu.Lock()
			err := s.closedErrorLocked()
			s.mu.Unlock()
			return 0, err
		case <-ctx.Done():
			return 0, wrapVolumeStreamError(ctx.Err(), s.local, "write", s.path)
		}
	}
	if s.writeUncertain {
		s.mu.Unlock()
		return 0, &Error{
			Kind:    ErrFilesystem,
			Message: "volume write stream state is uncertain after cancellation; close or abort the stream",
		}
	}
	s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, wrapVolumeStreamError(err, s.local, "write", s.path)
	}
	if err := s.inner.Write(ctx, data); err != nil {
		written := 0
		var native *ffi.Error
		if errors.As(err, &native) && native.BytesWritten != nil {
			written = int(*native.BytesWritten)
		}
		wrapped := wrapVolumeStreamError(err, s.local, "write", s.path)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || IsKind(wrapped, ErrCancelled) {
			s.mu.Lock()
			s.writeUncertain = true
			s.mu.Unlock()
		}
		if IsKind(wrapped, ErrInvalidHandle) {
			// A concurrent Close may have removed the native handle between
			// releasing s.mu above and dispatching Write. Wait for any in-flight
			// Close so a failing upload surfaces its close error rather than
			// ErrInvalidHandle.
			s.mu.Lock()
			if s.closed {
				closedErr := s.closedErrorLocked()
				s.mu.Unlock()
				return written, closedErr
			}
			if s.closeDone != nil {
				done := s.closeDone
				s.mu.Unlock()
				select {
				case <-done:
					s.mu.Lock()
					closedErr := s.closedErrorLocked()
					s.mu.Unlock()
					return written, closedErr
				case <-ctx.Done():
					return written, wrapVolumeStreamError(ctx.Err(), s.local, "write", s.path)
				}
			}
			s.mu.Unlock()
		}
		return written, wrapped
	}
	return len(data), nil
}

// closedErrorLocked reports a failed close or ErrInvalidHandle after a
// successful close or abort. Caller must hold s.mu.
func (s *VolumeFsWriteSink) closedErrorLocked() error {
	if s.closeErr != nil {
		return s.closeErr
	}
	if s.aborted {
		return &Error{Kind: ErrInvalidHandle, Message: "volume write stream aborted"}
	}
	if s.closed {
		return &Error{Kind: ErrInvalidHandle, Message: "volume write stream already closed"}
	}
	return nil
}

// Close finalises the write and waits for confirmation. Concurrent or repeated
// calls wait for the first close to finish and return its result without
// dispatching again.
func (s *VolumeFsWriteSink) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		err := s.closeErr
		if s.aborted {
			err = &Error{Kind: ErrInvalidHandle, Message: "volume write stream aborted"}
		}
		s.mu.Unlock()
		return err
	}
	if s.closeDone != nil {
		done := s.closeDone
		s.mu.Unlock()
		select {
		case <-done:
			s.mu.Lock()
			err := s.closeErr
			s.mu.Unlock()
			return err
		case <-ctx.Done():
			return wrapVolumeStreamError(ctx.Err(), s.local, "close", s.path)
		}
	}
	done := make(chan struct{})
	s.closeDone = done
	s.mu.Unlock()

	err := wrapVolumeStreamError(s.inner.Close(ctx), s.local, "close", s.path)

	s.mu.Lock()
	s.closeErr = err
	s.closed = true
	close(done)
	s.mu.Unlock()
	return err
}

// Abort releases an unfinalized write stream handle without completing a cloud
// upload. Safe to defer immediately after WriteStream: if Close has already
// started or completed, Abort is a no-op and returns nil.
func (s *VolumeFsWriteSink) Abort() error {
	s.mu.Lock()
	if s.closed || s.closeDone != nil {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.aborted = true
	s.mu.Unlock()
	return wrapVolumeStreamError(s.inner.Abort(), s.local, "abort", s.path)
}

// owned dispatches a metadata operation through the exact-size response symbol.
func (fs *VolumeFs) owned(ctx context.Context, op, relPath string, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateVolumeUTF8Path(relPath); err != nil {
		return err
	}
	target := fs.target
	if fs.root != "" {
		if err := validateVolumePath(relPath); err != nil {
			return err
		}
		target = fs.root
		op = "local_" + op
	}
	args := map[string]any{"path": relPath}
	if fs.root != "" {
		args["clean_path"] = filepath.Clean(relPath)
	}
	err := ffi.VolumeFsOpOwned(ctx, fs.resource, target, op, args, result)
	if fs.root != "" {
		return wrapLocalVolumeError(err, strings.TrimPrefix(op, "local_"), relPath)
	}
	return wrapFFI(err)
}

// twoPath validates and dispatches copy/rename against both paths.
func (fs *VolumeFs) twoPath(ctx context.Context, op, src, dst string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateVolumeUTF8Path(src); err != nil {
		return err
	}
	if err := validateVolumeUTF8Path(dst); err != nil {
		return err
	}
	target := fs.target
	if fs.root != "" {
		if err := validateVolumePath(src); err != nil {
			return err
		}
		if err := validateVolumePath(dst); err != nil {
			return err
		}
		target = fs.root
	}
	args := map[string]any{
		"path": src,
		"dst":  dst,
	}
	if fs.root != "" {
		args["clean_path"] = filepath.Clean(src)
		args["clean_dst"] = filepath.Clean(dst)
	}
	var err error
	if fs.resource != nil {
		err = fs.resource.Operation(ctx, "fs_"+op, args, nil)
	} else {
		nativeOp := op
		if fs.root != "" {
			nativeOp = "local_" + op
		}
		err = ffi.VolumeFsOp(ctx, target, nativeOp, args, nil)
	}
	if fs.root != "" {
		err = wrapLocalVolumeError(err, op, dst)
	} else {
		err = wrapFFI(err)
	}
	if unknownVolumeFsOperation(err) {
		return &Error{Kind: ErrUnsupportedOperation, Message: fmt.Sprintf("native SDK does not support volume filesystem %s; update the native SDK", op)}
	}
	return err
}

// unknownVolumeFsOperation recognizes both older-native unknown-operation
// shapes for copy/rename without masking unrelated errors.
func unknownVolumeFsOperation(err error) bool {
	const (
		cloudUnknown = "unknown volume fs operation"
		localUnknown = "invalid config: unknown local volume fs operation"
	)
	var native *ffi.Error
	if errors.As(err, &native) {
		if native.Kind == ffi.KindInvalidArgument && native.Message == cloudUnknown {
			return true
		}
		if native.Kind == ffi.KindInvalidConfig && native.Message == localUnknown {
			return true
		}
	}
	var sdkErr *Error
	if errors.As(err, &sdkErr) {
		if sdkErr.Kind == ErrInvalidArgument && sdkErr.Message == cloudUnknown {
			return true
		}
		if sdkErr.Kind == ErrInvalidConfig && sdkErr.Message == localUnknown {
			return true
		}
	}
	return false
}

// call uses the native capability-based implementation for local volumes too.
// Passing the retained root avoids looking up the volume through a different
// default backend after environment or backend selection changes.
func (fs *VolumeFs) call(ctx context.Context, op, relPath string, args map[string]any, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateVolumeUTF8Path(relPath); err != nil {
		return err
	}
	target := fs.target
	if fs.root != "" {
		if err := validateVolumePath(relPath); err != nil {
			return err
		}
		target = fs.root
		op = "local_" + op
	}
	if args == nil {
		args = make(map[string]any)
	}
	args["path"] = relPath
	if fs.root != "" {
		// Preserve the old lexical destination, but reject ambiguous symlink/.. paths.
		args["clean_path"] = filepath.Clean(relPath)
	}
	var err error
	if fs.resource != nil {
		err = fs.resource.Operation(ctx, "fs_"+strings.TrimPrefix(op, "local_"), args, result)
	} else {
		err = ffi.VolumeFsOp(ctx, target, op, args, result)
	}
	if fs.root != "" {
		return wrapLocalVolumeError(err, strings.TrimPrefix(op, "local_"), relPath)
	}
	return wrapFFI(err)
}

// validateVolumeUTF8Path rejects non-UTF-8 strings before JSON encoding or
// native dispatch; json.Marshal would otherwise rewrite invalid bytes to U+FFFD
// and silently redirect mutations onto a different file.
func validateVolumeUTF8Path(path string) error {
	if !utf8.ValidString(path) {
		return &Error{
			Kind:    ErrInvalidArgument,
			Message: fmt.Sprintf("volume path %q is not valid UTF-8", path),
		}
	}
	return nil
}

// This early lexical rejection preserves the Go API's relative-path contract.
// Send both spellings to the native layer so it can detect symlink/.. ambiguity
// against the pinned root before touching either destination.
func validateVolumePath(path string) error {
	if filepath.IsAbs(path) || filepath.VolumeName(path) != "" || strings.HasPrefix(path, "/") || strings.HasPrefix(path, string(filepath.Separator)) {
		return fmt.Errorf("%w: absolute path %q", ErrPathEscape, path)
	}
	clean := filepath.Clean(path)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: %q", ErrPathEscape, path)
	}
	return nil
}

func wrapVolumeStreamError(err error, local bool, op, path string) error {
	if local {
		return wrapLocalVolumeError(err, op, path)
	}
	return wrapFFI(err)
}

func wrapLocalVolumeError(err error, op, path string) error {
	var native *ffi.Error
	if errors.As(err, &native) {
		if native.VolumePath != "" {
			path = native.VolumePath
		}
		// Older native libraries reject the new local operation names before
		// touching a filesystem. Never fall back to unconfined host operations.
		if native.Kind == ffi.KindInvalidArgument && native.Message == "unknown volume fs operation" {
			return &Error{Kind: ErrUnsupportedOperation, Message: "native SDK does not support confined local volume operations; update the native SDK"}
		}
		if native.Kind != "volume_path_escape" && native.OSError != nil {
			// The native library shares our host OS. Windows codes occupy 32 bits,
			// even when Rust's signed raw_os_error representation is negative.
			return &os.PathError{Op: op, Path: path, Err: syscall.Errno(uint32(*native.OSError))}
		}
		switch native.Kind {
		case "volume_path_escape":
			return fmt.Errorf("%w: %s", ErrPathEscape, native.Message)
		case "volume_path_not_found":
			return &os.PathError{Op: op, Path: path, Err: os.ErrNotExist}
		case "volume_path_exists":
			return &os.PathError{Op: op, Path: path, Err: os.ErrExist}
		case "volume_path_permission":
			return &os.PathError{Op: op, Path: path, Err: os.ErrPermission}
		case "volume_path_not_directory":
			return &os.PathError{Op: op, Path: path, Err: syscall.ENOTDIR}
		case "volume_path_is_directory":
			return &os.PathError{Op: op, Path: path, Err: syscall.EISDIR}
		}
	}
	return wrapFFI(err)
}
