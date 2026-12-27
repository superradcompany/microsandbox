package microsandbox

import (
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestMetricsFromFFIPreservesTimestamp(t *testing.T) {
	ms := int64(1_700_000_000_123)
	got := metricsFromFFI(&ffi.Metrics{TimestampUnixMs: &ms})
	if !got.Timestamp.Equal(time.UnixMilli(ms).UTC()) {
		t.Fatalf("Timestamp = %v", got.Timestamp)
	}
}

func TestMetricsFromFFIUsesZeroTimestampWhenAbsent(t *testing.T) {
	got := metricsFromFFI(&ffi.Metrics{})
	if !got.Timestamp.IsZero() {
		t.Fatalf("Timestamp = %v, want zero", got.Timestamp)
	}
}
