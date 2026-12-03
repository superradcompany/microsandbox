package ffi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

const maxDNSExpiryGraceSecs uint64 = 3600

// CheckDNSExpiryGrace prevents an older native SDK from silently dropping a duration.
func (library *Library) CheckDNSExpiryGrace(ctx context.Context, seconds *uint64) error {
	if seconds == nil {
		return nil
	}

	if *seconds > maxDNSExpiryGraceSecs {
		return &Error{Kind: KindInvalidArgument, Message: fmt.Sprintf("DNS revalidation grace must be between 0 and %d seconds", maxDNSExpiryGraceSecs)}
	}

	raw, err := library.SnapshotObjectCall(ctx, 0, map[string]any{"op": "dns_expiry_grace"})
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var native *Error
		if !errors.As(err, &native) || (native.Kind != KindUnsupportedOperation && native.Kind != KindInvalidArgument) {
			return err
		}
		return &Error{Kind: KindUnsupportedOperation, Message: "DNS revalidation grace requires an updated native SDK"}
	}

	var supported bool
	if json.Unmarshal(raw, &supported) != nil || !supported {
		return &Error{Kind: KindUnsupportedOperation, Message: "native SDK did not acknowledge DNS revalidation grace"}
	}

	return nil
}
