package microsandbox

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/superradcompany/microsandbox/sdk/go/internal/ffi"
)

func TestSandboxEventJSONContract(t *testing.T) {
	data, err := os.ReadFile("../../packages/protocol-fixtures/sandbox-events-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Exported json.RawMessage `json:"exported"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range cases {
		var event SandboxEvent
		if err := json.Unmarshal(fixture.Exported, &event); err != nil {
			t.Fatal(err)
		}
		t.Run(event.Kind, func(t *testing.T) {
			encoded, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			var got, want map[string]any
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(fixture.Exported, &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("round-trip event = %s, want %s", encoded, fixture.Exported)
			}
		})
	}
}

func TestRecordingFiltersAreForwardedByCreateAndRestoreOptions(t *testing.T) {
	filter := EventRecordingFilter{
		Category: EventCategoryNetwork, Kind: EventKindSecret,
		Outcomes:   []EventOutcome{EventOutcomeSubstituted},
		Directions: []PolicyDirection{},
	}
	var create SandboxConfig
	WithRecordEvents(EventCategoryNetwork)(&create)
	WithRecordEventFilters(filter)(&create)
	var restore RestoreConfig
	WithRestoreRecordEvents(EventCategoryNetwork)(&restore)
	WithRestoreRecordEventFilters(filter)(&restore)
	created := buildFFICreateOptions(create)
	restored := buildFFIRestoreOptions("snapshot", restore)
	for _, options := range []any{created, restored} {
		encoded, err := json.Marshal(options)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]json.RawMessage
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		if got := string(decoded["record_event_filters"]); got != `[{"category":"network","kind":"secret","outcomes":["substituted"],"directions":[]}]` {
			t.Fatalf("record_event_filters = %s", got)
		}
		if _, exists := decoded["record_events"]; exists {
			t.Fatal("category shorthand should be cleared by the filter option")
		}
	}
	WithRecordEventFilters()(&create)
	WithRestoreRecordEventFilters()(&restore)
	for _, filters := range []*[]ffi.EventRecordingFilter{
		buildFFICreateOptions(create).RecordEventFilters,
		buildFFIRestoreOptions("snapshot", restore).RecordEventFilters,
	} {
		if filters == nil || *filters == nil || len(*filters) != 0 {
			t.Fatalf("explicitly disabled recording must encode as an empty array: %#v", filters)
		}
	}
}

func TestLogOptionsToFFI(t *testing.T) {
	since := time.Unix(10, int64(123*time.Millisecond))
	until := time.Unix(20, int64(456*time.Millisecond))

	got := logOptionsToFFI(LogOptions{
		Tail:    50,
		Since:   since,
		Until:   until,
		Sources: []LogSource{LogSourceStdout, LogSourceSystem},
	})

	if got.Tail != 50 {
		t.Errorf("Tail = %d, want 50", got.Tail)
	}
	if got.SinceMs == nil || *got.SinceMs != since.UnixMilli() {
		t.Errorf("SinceMs = %v, want %d", got.SinceMs, since.UnixMilli())
	}
	if got.UntilMs == nil || *got.UntilMs != until.UnixMilli() {
		t.Errorf("UntilMs = %v, want %d", got.UntilMs, until.UnixMilli())
	}
	if want := []string{"stdout", "system"}; !reflect.DeepEqual(got.Sources, want) {
		t.Errorf("Sources = %v, want %v", got.Sources, want)
	}
}

func TestLogEntriesFromFFI(t *testing.T) {
	sessionID := uint64(7)
	entries, err := logEntriesFromFFI([]ffi.LogEntry{{
		Source:      "stdout",
		SessionID:   &sessionID,
		TimestampMs: 1234,
		DataB64:     "aGVsbG8K",
		Cursor:      "AQECAwQ=",
	}})
	if err != nil {
		t.Fatalf("logEntriesFromFFI: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1", len(entries))
	}
	if entries[0].Source != LogSourceStdout {
		t.Errorf("Source = %q, want %q", entries[0].Source, LogSourceStdout)
	}
	if entries[0].SessionID == nil || *entries[0].SessionID != sessionID {
		t.Errorf("SessionID = %v, want %d", entries[0].SessionID, sessionID)
	}
	if entries[0].Timestamp.UnixMilli() != 1234 {
		t.Errorf("Timestamp = %d, want 1234", entries[0].Timestamp.UnixMilli())
	}
	if entries[0].Text() != "hello\n" {
		t.Errorf("Text = %q, want %q", entries[0].Text(), "hello\n")
	}
	if entries[0].Cursor != "AQECAwQ=" {
		t.Errorf("Cursor = %q, want %q", entries[0].Cursor, "AQECAwQ=")
	}
}

func TestLogStreamOptionsToFFI(t *testing.T) {
	since := time.Unix(30, int64(789*time.Millisecond))
	until := time.Unix(40, int64(0))

	got := logStreamOptionsToFFI(LogStreamOptions{
		Sources: []LogSource{LogSourceStdout, LogSourceSystem},
		Since:   since,
		Until:   until,
		Follow:  true,
	})

	if got.SinceMs == nil || *got.SinceMs != since.UnixMilli() {
		t.Errorf("SinceMs = %v, want %d", got.SinceMs, since.UnixMilli())
	}
	if got.UntilMs == nil || *got.UntilMs != until.UnixMilli() {
		t.Errorf("UntilMs = %v, want %d", got.UntilMs, until.UnixMilli())
	}
	if got.FromCursor != nil {
		t.Errorf("FromCursor = %v, want nil", got.FromCursor)
	}
	if !got.Follow {
		t.Errorf("Follow = false, want true")
	}
	if want := []string{"stdout", "system"}; !reflect.DeepEqual(got.Sources, want) {
		t.Errorf("Sources = %v, want %v", got.Sources, want)
	}
}

func TestLogStreamOptionsToFFI_FromCursor(t *testing.T) {
	got := logStreamOptionsToFFI(LogStreamOptions{
		FromCursor: "AQECAwQ=",
	})
	if got.FromCursor == nil || *got.FromCursor != "AQECAwQ=" {
		t.Errorf("FromCursor = %v, want %q", got.FromCursor, "AQECAwQ=")
	}
	if got.SinceMs != nil {
		t.Errorf("SinceMs = %v, want nil", got.SinceMs)
	}
}
