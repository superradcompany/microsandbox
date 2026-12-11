package microsandbox

import (
	"context"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

// NetworkEventStreamOptions controls replay and following for policy events.
type NetworkEventStreamOptions struct {
	Since      time.Time
	Until      time.Time
	FromCursor string
	Follow     bool
}

// NetworkEvent is a structured policy decision recorded by the host runtime.
type NetworkEvent struct {
	Kind          string  `json:"kind"`
	Outcome       string  `json:"outcome"`
	Destination   string  `json:"destination"`
	Direction     string  `json:"direction"`
	Protocol      string  `json:"protocol"`
	Reason        *string `json:"reason,omitempty"`
	Peer          *string `json:"peer,omitempty"`
	GuestDst      *string `json:"guest_dst,omitempty"`
	SecretEnvVar  *string `json:"secret_env_var,omitempty"`
	Location      *string `json:"location,omitempty"`
	Field         *string `json:"field,omitempty"`
	Method        *string `json:"method,omitempty"`
	Path          *string `json:"path,omitempty"`
	Http2StreamID *uint32 `json:"http2_stream_id,omitempty"`
	TimestampMs   int64   `json:"timestamp_ms"`
	Cursor        string  `json:"cursor"`
}

// NetworkEventStreamHandle receives network policy decisions.
type NetworkEventStreamHandle struct {
	inner *ffi.LogStreamHandle
}

// NetworkEventStream opens the recorded policy events for a local sandbox.
func (s *Sandbox) NetworkEventStream(ctx context.Context, opts NetworkEventStreamOptions) (*NetworkEventStreamHandle, error) {
	streamOpts := LogStreamOptions{
		Since: opts.Since, Until: opts.Until, FromCursor: opts.FromCursor, Follow: opts.Follow,
	}
	stream, err := s.inner.NetworkEventStream(ctx, logStreamOptionsToFFI(streamOpts))
	if err != nil {
		return nil, wrapFFI(err)
	}
	return &NetworkEventStreamHandle{inner: stream}, nil
}

// Recv receives the next event, or nil when the stream ends.
func (h *NetworkEventStreamHandle) Recv(ctx context.Context) (*NetworkEvent, error) {
	var event NetworkEvent
	more, err := h.inner.RecvNetworkEvent(ctx, &event)
	if err != nil || !more {
		return nil, wrapFFI(err)
	}
	return &event, nil
}

// Close stops the stream and releases its resources.
func (h *NetworkEventStreamHandle) Close() error {
	return wrapFFI(h.inner.Close())
}
