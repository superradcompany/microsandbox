package ffi

import (
	"context"
	"errors"
	"testing"
)

func TestNativeResultSuccessTransfersOwnership(t *testing.T) {
	done := make(chan nativeCallResult, 1)
	done <- nativeCallResult{out: `{"handle":42}`}
	out, err := awaitNativeResult(context.Background(), done,
		func() { t.Error("successful call was cancelled") },
		func(string) { t.Error("delivered resource was released") })
	if err != nil || salvageHandle(out) != 42 {
		t.Fatalf("result = %q, %v", out, err)
	}
}

func TestCloseAbandonedFsHandleReleasesOnlyPublishedHandles(t *testing.T) {
	for _, test := range []struct {
		name string
		out  string
		want []uint64
	}{
		{name: "valid", out: `{"handle":42}`, want: []uint64{42}},
		{name: "zero", out: `{"handle":0}`},
		{name: "malformed", out: `{`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var released []uint64
			closeAbandonedFsHandle(test.out, "fs_open_file", func(handle uint64) {
				released = append(released, handle)
			})
			if len(released) != len(test.want) {
				t.Fatalf("released = %v, want %v", released, test.want)
			}
			for index, handle := range test.want {
				if released[index] != handle {
					t.Fatalf("released = %v, want %v", released, test.want)
				}
			}
		})
	}
}

func TestCloseAbandonedFsStreamReleasesOnlyPublishedStreams(t *testing.T) {
	for _, test := range []struct {
		name string
		out  string
		want []uint64
	}{
		{name: "valid", out: `{"stream_handle":7}`, want: []uint64{7}},
		{name: "zero", out: `{"stream_handle":0}`},
		{name: "malformed", out: `null`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var released []uint64
			closeAbandonedFsStream(test.out, "fs_handle_read_stream", func(stream uint64) {
				released = append(released, stream)
			})
			if len(released) != len(test.want) {
				t.Fatalf("released = %v, want %v", released, test.want)
			}
			for index, stream := range test.want {
				if released[index] != stream {
					t.Fatalf("released = %v, want %v", released, test.want)
				}
			}
		})
	}
}

func TestCancelledNativeResultReleasesLateSuccess(t *testing.T) {
	for _, nativeError := range []error{nil, errors.New("native cancelled")} {
		name := "failure"
		if nativeError == nil {
			name = "success"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			done := make(chan nativeCallResult)
			cancelled := make(chan struct{})
			finished := make(chan struct{})
			released := make(chan uint64, 1)
			go func() {
				defer close(finished)
				out, err := awaitNativeResult(ctx, done, func() { close(cancelled) }, func(out string) {
					released <- salvageHandle(out)
				})
				if out != "" || !errors.Is(err, context.Canceled) {
					t.Errorf("result = %q, %v", out, err)
				}
			}()
			<-cancelled
			select {
			case <-finished:
				t.Fatal("returned before native arguments were safe to release")
			default:
			}
			done <- nativeCallResult{out: `{"handle":42}`, err: nativeError}
			<-finished
			if nativeError == nil {
				if handle := <-released; handle != 42 {
					t.Fatalf("released %d", handle)
				}
			} else if len(released) != 0 {
				t.Fatal("released a handle from a failed native call")
			}
		})
	}
}
