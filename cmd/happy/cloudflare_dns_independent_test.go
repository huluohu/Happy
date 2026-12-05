package main

import "testing"

func TestIndependentCloudflareRawModePrivacy(t *testing.T) {
	for _, args := range [][]string{{"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-healthcheck=false"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-recovery-inspect=false"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-mcp-stdio=false"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-management-ca=/OTHER-SECRET"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-listen=127.0.0.1:01024"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-listen=localhost:16666"}, {"-ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-help"}, {"--ddns-cloudflare-input=/PRIVATE-CF-MARKER", "-data"}} {
		localAINativeFailureCase(t, args, "cloudflare_dns_startup_conflict")
	}
}
