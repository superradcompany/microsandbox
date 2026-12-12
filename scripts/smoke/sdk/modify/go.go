// Public Go SDK boundary used by run.py. Run with microsandbox_ffi_path.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	m "github.com/superradcompany/microsandbox/sdk/go"
	"os"
)

func main() {
	var request struct {
		Name      string
		Connected bool
		Patch     m.ModifyOptions
		Proxy     *struct {
			Protocol string
			Address  string
		}
	}
	if err := json.NewDecoder(os.Stdin).Decode(&request); err != nil {
		panic(err)
	}
	if request.Proxy != nil {
		switch request.Proxy.Protocol {
		case "http_connect":
			request.Patch.Network.OutboundProxy = m.HTTPConnectProxy(request.Proxy.Address)
		case "socks5":
			request.Patch.Network.OutboundProxy = m.SOCKS5Proxy(request.Proxy.Address)
		default:
			panic("unsupported test proxy")
		}
	}
	ctx := context.Background()
	var sandbox *m.Sandbox
	var err error
	if request.Connected {
		sandbox, err = m.GetRunningSandbox(ctx, request.Name)
	} else {
		sandbox, err = m.GetSandbox(ctx, request.Name)
	}
	if err != nil {
		panic(err)
	}
	defer sandbox.Close()
	plan, err := sandbox.Modify(ctx, request.Patch)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(plan); err != nil {
		panic(err)
	}
}
