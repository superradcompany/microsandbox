package ffi

import (
	"context"
	"errors"
	"testing"
)

func TestDNSGraceValidationBeforeNativeLoad(t *testing.T) {
	library := &Library{}
	if err := library.CheckDNSExpiryGrace(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	invalid := uint64(3601)
	if err := library.CheckDNSExpiryGrace(context.Background(), &invalid); err == nil {
		t.Fatal("out-of-range DNS grace accepted")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	zero := uint64(0)
	if err := library.CheckDNSExpiryGrace(ctx, &zero); !errors.Is(err, context.Canceled) {
		t.Fatalf("explicit zero lost before native capability admission: %v", err)
	}
}
