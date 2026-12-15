package microsandbox

import (
	"context"
	"math"
	"testing"
)

func newOutput(stdout, stderr string, code int) *ExecOutput {
	return &ExecOutput{
		stdout:   []byte(stdout),
		stderr:   []byte(stderr),
		exitCode: code,
	}
}

func TestExecOutputStdout(t *testing.T) {
	o := newOutput("hello\n", "", 0)
	if o.Stdout() != "hello\n" {
		t.Errorf("got %q", o.Stdout())
	}
	if string(o.StdoutBytes()) != "hello\n" {
		t.Errorf("StdoutBytes mismatch")
	}
}

func TestExecOutputStderr(t *testing.T) {
	o := newOutput("", "oops\n", 1)
	if o.Stderr() != "oops\n" {
		t.Errorf("got %q", o.Stderr())
	}
	if string(o.StderrBytes()) != "oops\n" {
		t.Errorf("StderrBytes mismatch")
	}
}

func TestExecOutputExitCode(t *testing.T) {
	cases := []struct {
		code    int
		success bool
	}{
		{0, true},
		{1, false},
		{127, false},
		{-1, false},
	}
	for _, c := range cases {
		o := newOutput("", "", c.code)
		if o.ExitCode() != c.code {
			t.Errorf("ExitCode: got %d, want %d", o.ExitCode(), c.code)
		}
		if o.Success() != c.success {
			t.Errorf("Success: got %v for exit %d", o.Success(), c.code)
		}
	}
}

func TestExecOutputEmptyOutput(t *testing.T) {
	o := newOutput("", "", 0)
	if o.Stdout() != "" {
		t.Error("Stdout should be empty string, not nil conversion artifact")
	}
	if o.Stderr() != "" {
		t.Error("Stderr should be empty string")
	}
}

func TestExecEventKindConstants(t *testing.T) {
	// Verify the constants are distinct — a renumbering would silently break
	// the event dispatch switch in callers.
	kinds := []ExecEventKind{
		ExecEventStarted,
		ExecEventStdout,
		ExecEventStderr,
		ExecEventExited,
		ExecEventFailed,
		ExecEventStdinError,
		ExecEventDone,
	}
	seen := make(map[ExecEventKind]bool, len(kinds))
	for _, k := range kinds {
		if seen[k] {
			t.Errorf("duplicate ExecEventKind value %d", int(k))
		}
		seen[k] = true
	}
}

func TestExecEventFields(t *testing.T) {
	started := ExecEvent{Kind: ExecEventStarted, PID: 42}
	if started.PID != 42 {
		t.Errorf("PID: got %d, want 42", started.PID)
	}

	stdout := ExecEvent{Kind: ExecEventStdout, Data: []byte("hello")}
	if string(stdout.Data) != "hello" {
		t.Errorf("Data: got %q", stdout.Data)
	}

	exited := ExecEvent{Kind: ExecEventExited, ExitCode: 1}
	if exited.ExitCode != 1 {
		t.Errorf("ExitCode: got %d, want 1", exited.ExitCode)
	}

	failed := ExecEvent{Kind: ExecEventFailed, Failure: &ExecFailure{Message: "boom"}}
	if failed.Failure == nil || failed.Failure.Message != "boom" {
		t.Errorf("Failure: got %+v", failed.Failure)
	}

	done := ExecEvent{Kind: ExecEventDone}
	if done.Kind != ExecEventDone {
		t.Errorf("Kind: got %d, want ExecEventDone", done.Kind)
	}
}

func TestCollectedExecutionRejectsStdinBeforeDispatch(t *testing.T) {
	sb := &Sandbox{}
	ctx := context.Background()
	for name, run := range map[string]func() (*ExecOutput, error){
		"exec":    func() (*ExecOutput, error) { return sb.Exec(ctx, "cat", nil, WithExecStdinPipe()) },
		"shell":   func() (*ExecOutput, error) { return sb.Shell(ctx, "cat", WithExecStdinPipe()) },
		"default": func() (*ExecOutput, error) { return sb.ExecDefault(ctx, WithExecStdinPipe()) },
	} {
		if _, err := run(); !IsKind(err, ErrInvalidConfig) {
			t.Errorf("%s: expected invalid config, got %v", name, err)
		}
	}
}

func TestMaxExecTimeoutRoundsUpWithoutOverflow(t *testing.T) {
	if got := timeoutSecsCeil(math.MaxInt64); got != 9223372037 {
		t.Fatalf("maximum duration rounded to %d seconds", got)
	}
}

func TestCollectedExecRejectsPipeAndBytes(t *testing.T) {
	_, err := execOptionsToFFI(ExecConfig{StdinPipe: true, StdinBytes: []byte("x")})
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestExecStdinOptionsLastWins(t *testing.T) {
	var config ExecConfig
	WithExecStdinBytes([]byte("first"))(&config)
	WithExecStdinPipe()(&config)
	if config.StdinBytes != nil || !config.StdinPipe {
		t.Fatalf("pipe did not win: %#v", config)
	}

	WithExecStdinBytes([]byte("last"))(&config)
	opts, err := execOptionsToFFI(config)
	if err != nil {
		t.Fatal(err)
	}
	if opts.StdinB64 == nil || *opts.StdinB64 != "bGFzdA==" || opts.StdinPipe {
		t.Fatalf("bytes did not win: %#v", opts)
	}
}

func TestExecOptionsToFFIValidatesAndNormalizesRlimits(t *testing.T) {
	opts, err := execOptionsToFFI(ExecConfig{
		Rlimits: []Rlimit{{Resource: "Nofile", Soft: 64, Hard: 128}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(opts.Rlimits) != 1 || opts.Rlimits[0].Resource != "nofile" {
		t.Fatalf("rlimits = %#v", opts.Rlimits)
	}

	_, err = execOptionsToFFI(ExecConfig{
		Rlimits: []Rlimit{{Resource: "bogus", Soft: 1, Hard: 2}},
	})
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("unknown resource err = %v, want ErrInvalidConfig", err)
	}

	_, err = execOptionsToFFI(ExecConfig{
		Rlimits: []Rlimit{{Resource: RlimitNofile, Soft: 2, Hard: 1}},
	})
	if !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("inverted range err = %v, want ErrInvalidConfig", err)
	}
}
