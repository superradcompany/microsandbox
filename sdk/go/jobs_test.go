package microsandbox

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"
)

func TestJobOutputPreservesBytesAndCursor(t *testing.T) {
	var entry JobLogEntry
	if err := json.Unmarshal([]byte(`{"timestamp":1,"source":"stdout","data_base64":"/wAK","cursor":"job_1:1"}`), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Source != JobOutputStdout || string(entry.Data) != string([]byte{255, 0, 10}) || entry.Cursor != "job_1:1" {
		t.Fatalf("bad output: %#v", entry)
	}
}
func TestDetachedOptionsReuseExistingExecOptions(t *testing.T) {
	config := jobExecConfig{ExecConfig: ExecConfig{StdinPipe: true}}
	options := []JobExecOption{WithExecCwd("/tmp"), WithExecTTY(false), WithExecStdinNull()}
	for _, option := range options {
		option.applyJob(&config)
	}
	if config.Cwd != "/tmp" || config.StdinPipe {
		t.Fatalf("bad options: %#v", config)
	}
}

func TestApplyJobStdinBytesMapsToJobInput(t *testing.T) {
	cfg := jobExecConfig{ExecConfig: ExecConfig{StdinPipe: true}}
	WithExecStdinBytes([]byte("hello")).applyJob(&cfg)
	if err := applyJobStdinBytes(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.input == nil || base64.StdEncoding.EncodeToString(*cfg.input) != "aGVsbG8=" {
		t.Fatalf("input = %v", cfg.input)
	}
	if cfg.StdinPipe {
		t.Fatal("stdin pipe should be cleared for fixed bytes")
	}
}

func TestApplyJobStdinBytesRejectsJobInputConflict(t *testing.T) {
	cfg := jobExecConfig{ExecConfig: ExecConfig{StdinPipe: true}}
	WithJobInput([]byte("first")).applyJob(&cfg)
	WithExecStdinBytes([]byte("second")).applyJob(&cfg)
	if err := applyJobStdinBytes(&cfg); !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestApplyJobStdinBytesRejectsTTY(t *testing.T) {
	cfg := jobExecConfig{ExecConfig: ExecConfig{TTY: true, StdinBytes: []byte("hello")}}
	if err := applyJobStdinBytes(&cfg); !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestApplyJobStdinBytesRejectsOversize(t *testing.T) {
	cfg := jobExecConfig{ExecConfig: ExecConfig{StdinBytes: make([]byte, 64*1024+1)}}
	if err := applyJobStdinBytes(&cfg); !IsKind(err, ErrInvalidConfig) {
		t.Fatalf("err = %v, want ErrInvalidConfig", err)
	}
}

func TestJobResourceLimitsMatchDeprecatedOption(t *testing.T) {
	legacy := jobExecConfig{}
	WithJobRlimits(JobRlimit{Resource: "nofile", Soft: 64, Hard: 128}).applyJob(&legacy)

	canonical := jobExecConfig{}
	WithJobResourceLimits(Rlimit{Resource: RlimitNofile, Soft: 64, Hard: 128}).applyJob(&canonical)

	if !reflect.DeepEqual(legacy.limits, canonical.limits) {
		t.Fatalf("legacy %#v != canonical %#v", legacy.limits, canonical.limits)
	}
}

func TestJobRlimitsUseCoreResourceSpelling(t *testing.T) {
	wire := jobRlimitsJSON([]Rlimit{
		{Resource: RlimitNofile, Soft: 64, Hard: 128},
		{Resource: RlimitRtprio, Soft: 1, Hard: 2},
	})
	if len(wire) != 2 || wire[0].Resource != "Nofile" || wire[1].Resource != "Rtprio" {
		t.Fatalf("wire = %#v", wire)
	}
}

func TestBuildJobStartOptionsMapsExecRlimits(t *testing.T) {
	cfg := jobExecConfig{ExecConfig: ExecConfig{
		Rlimits: []Rlimit{{Resource: RlimitNofile, Soft: 64, Hard: 128}},
	}}
	options, err := buildJobStartOptions("true", nil, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	wire, ok := options["rlimits"].([]jobRlimitJSON)
	if !ok || len(wire) != 1 || wire[0].Resource != "Nofile" || wire[0].Soft != 64 {
		t.Fatalf("rlimits = %#v", options["rlimits"])
	}
}

func TestBuildJobStartOptionsRejectsTwoLimitSourcesInEitherOrder(t *testing.T) {
	execLimit := WithExecRlimits(Rlimit{Resource: RlimitNofile, Soft: 64, Hard: 128})
	jobLimit := WithJobResourceLimits(Rlimit{Resource: RlimitNproc, Soft: 8, Hard: 16})

	for name, apply := range map[string]func(*jobExecConfig){
		"exec-then-job": func(cfg *jobExecConfig) { execLimit(&cfg.ExecConfig); jobLimit.applyJob(cfg) },
		"job-then-exec": func(cfg *jobExecConfig) { jobLimit.applyJob(cfg); execLimit(&cfg.ExecConfig) },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := jobExecConfig{ExecConfig: ExecConfig{StdinPipe: true}}
			apply(&cfg)
			if _, err := buildJobStartOptions("true", nil, &cfg); !IsKind(err, ErrInvalidConfig) {
				t.Fatalf("err = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
