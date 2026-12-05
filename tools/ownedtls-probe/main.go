//go:build happy_owned_tls_probe

// This compile-only probe intentionally requires the separate test bridge tag.
package main

import (
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/ddnscloudflare"
)

func main() {
	_ = core.LoadOwnedCloudflareDNSCredentialsForTest
	_ = ddnscloudflare.BindOwnedTLSFixtureForTest
}
