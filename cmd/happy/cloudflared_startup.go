package main

import (
	"context"
	"fmt"
	"happy.local/happy/internal/core"
)

// Explicit native preparation only. It transfers the pinned component to the
// gateway but never creates a tunnel process. Cleanup must follow Gateway.Close.
func configureCloudflaredStartup(ctx context.Context, g *core.Gateway, binary, credential, ca string) (func(), error) {
	noop := func() {}
	if binary == "" && credential == "" && ca == "" {
		return noop, nil
	}
	if binary == "" || credential == "" || ca == "" || g == nil || ctx == nil || ctx.Err() != nil {
		return noop, fmt.Errorf("cloudflared_startup_invalid")
	}
	trust, e := core.LoadCloudflaredEdgeTrust(ca)
	if e != nil {
		return noop, e
	}
	defer clear(trust)
	credentials, e := core.LoadCloudflaredCredentials(credential)
	if e != nil {
		return noop, e
	}
	component, e := core.OpenRestrictedCloudflaredComponent(ctx, binary)
	if e != nil {
		credentials.Close()
		return noop, e
	}
	if e = g.ConfigureCloudflared(ctx, component, credentials); e != nil {
		component.Close(context.Background())
		credentials.Close()
		return noop, e
	}
	if e = g.ConfigureCloudflaredEdgeTrust(trust); e != nil {
		g.Close()
		credentials.Close()
		return noop, e
	}
	return credentials.Close, nil
}
