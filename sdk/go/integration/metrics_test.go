//go:build integration && microsandbox_ffi_path

package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	microsandbox "github.com/superradcompany/microsandbox/sdk/go"
)

// TestMetricsStreamRecv subscribes to a 100ms metrics stream and pulls a
// few snapshots. Each must carry a non-decreasing uptime and a
// sandbox-attached memory limit.
func TestMetricsStreamRecv(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	stream, err := sb.MetricsStream(ctx, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("MetricsStream: %v", err)
	}
	defer stream.Close()

	var lastUptime time.Duration
	for i := 0; i < 3; i++ {
		m := recvMetricsEventually(t, ctx, stream, i)
		if m == nil {
			t.Fatalf("Recv #%d: stream closed early", i)
		}
		if m.Uptime < lastUptime {
			t.Errorf("Uptime non-monotonic: %v < %v", m.Uptime, lastUptime)
		}
		lastUptime = m.Uptime
		if m.MemoryLimitBytes == 0 {
			t.Errorf("MemoryLimitBytes: 0 (sandbox should have a memory cap)")
		}
	}
}

// TestMetricsStreamCloseStopsBackgroundTask verifies that Close releases
// resources and a subsequent Recv on the closed stream returns an error
// promptly rather than hanging.
func TestMetricsStreamCloseStopsBackgroundTask(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	stream, err := sb.MetricsStream(ctx, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("MetricsStream: %v", err)
	}

	// Pull at least one snapshot before closing.
	_ = recvMetricsEventually(t, ctx, stream, 0)
	if err := stream.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// After Close, the handle is gone, so Recv returns an error promptly
	// rather than hanging.
	recvCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := stream.Recv(recvCtx)
		result <- err
	}()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("Recv after Close: got nil error, want an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Recv after Close did not return within 5s")
	}
}

// TestMetricsStreamEndsWhenSandboxStops verifies that stopping the sandbox ends
// the metrics stream: Recv drains any buffered snapshot, then returns (nil, nil)
// rather than a per-tick error.
func TestMetricsStreamEndsWhenSandboxStops(t *testing.T) {
	sb := newTestSandbox(t)
	ctx := integrationCtx(t)

	stream, err := sb.MetricsStream(ctx, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("MetricsStream: %v", err)
	}
	defer stream.Close()

	if m := recvMetricsEventually(t, ctx, stream, 0); m == nil {
		t.Fatal("Recv while running: got nil, want a snapshot")
	}

	if err := sb.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	recvCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		m, err := stream.Recv(recvCtx)
		if err != nil {
			t.Fatalf("Recv after Stop: %v", err)
		}
		if m == nil {
			return
		}
	}
}

func recvMetricsEventually(
	t *testing.T,
	ctx context.Context,
	stream *microsandbox.MetricsStreamHandle,
	index int,
) *microsandbox.Metrics {
	t.Helper()

	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		recvCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		m, err := stream.Recv(recvCtx)
		cancel()
		if err == nil {
			return m
		}
		if !strings.Contains(err.Error(), "no live metrics slot") && !strings.Contains(err.Error(), "no verified live metrics slot") {
			t.Fatalf("Recv #%d: %v", index, err)
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}

	t.Fatalf("Recv #%d: %v", index, lastErr)
	return nil
}

// TestAllSandboxMetricsCoversMultipleSandboxes spins up two sandboxes and
// verifies that AllSandboxMetrics returns an entry for each, keyed by name.
func TestAllSandboxMetricsCoversMultipleSandboxes(t *testing.T) {
	ctx := integrationCtx(t)
	a := "go-sdk-allmetrics-a-" + t.Name()
	b := "go-sdk-allmetrics-b-" + t.Name()

	sbA, err := createSandbox(t, ctx, a, microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("CreateSandbox a: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sbA.Stop(stopCtx)
		_ = sbA.Close()
	})

	sbB, err := createSandbox(t, ctx, b, microsandbox.WithImage(goIntegrationImage))
	if err != nil {
		t.Fatalf("CreateSandbox b: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = sbB.Stop(stopCtx)
		_ = sbB.Close()
	})

	// Touch each so the metrics sampler picks them up.
	if _, err := sbA.Shell(ctx, "true"); err != nil {
		t.Fatalf("Shell a: %v", err)
	}
	if _, err := sbB.Shell(ctx, "true"); err != nil {
		t.Fatalf("Shell b: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)

	all, err := microsandbox.AllSandboxMetrics(ctx)
	if err != nil {
		t.Fatalf("AllSandboxMetrics: %v", err)
	}
	if _, ok := all[a]; !ok {
		t.Errorf("missing entry for %q in AllSandboxMetrics: %d entries", a, len(all))
	}
	if _, ok := all[b]; !ok {
		t.Errorf("missing entry for %q in AllSandboxMetrics", b)
	}
}

// TestMetricsTimestamps verifies that point-in-time, streamed, and all-sandbox
// samples carry a timestamp near the host clock.
func TestMetricsTimestamps(t *testing.T) {
	sb := sharedTestSandbox(t)
	ctx := integrationCtx(t)

	check := func(label string, m *microsandbox.Metrics) {
		t.Helper()
		if m == nil {
			t.Fatalf("%s: nil sample", label)
		}
		if m.Timestamp.IsZero() {
			t.Fatalf("%s: zero timestamp", label)
		}
		delta := time.Since(m.Timestamp)
		if delta < -time.Minute || delta > time.Minute {
			t.Fatalf("%s: timestamp %v is %v from host clock", label, m.Timestamp, delta)
		}
	}

	m, err := sb.Metrics(ctx)
	if err != nil {
		t.Fatalf("Metrics: %v", err)
	}
	check("point-in-time", m)

	stream, err := sb.MetricsStream(ctx, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("MetricsStream: %v", err)
	}
	defer stream.Close()
	streamed := recvMetricsEventually(t, ctx, stream, 0)
	check("streamed", streamed)

	all, err := microsandbox.AllSandboxMetrics(ctx)
	if err != nil {
		t.Fatalf("AllSandboxMetrics: %v", err)
	}
	sample, ok := all[sb.Name()]
	if !ok {
		t.Fatalf("AllSandboxMetrics: missing %q", sb.Name())
	}
	check("all-sandbox", sample)
}
