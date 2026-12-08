//go:build linux

package main

import (
	"path/filepath"
	"testing"
)

func TestContainerCertificateReceiverUsesExistingPrivateHTTPSState(t *testing.T) {
	data := t.TempDir()
	input := filepath.Join(data, "management-tls.json")
	const bind, origin, network = "0.0.0.0:16666", "https://localhost:16666", "172.31.96.0/24"
	if !containerManagedTLSReceiver(data, input, origin, bind, network) {
		t.Fatal("the normal private HTTPS storage layout was not recognized")
	}
	for _, tc := range []struct{ input, origin, bind, network string }{
		{input, "", bind, network}, {input, origin, "", network},
		{input, origin, bind, ""}, {input, origin, bind, "0.0.0.0/0"},
		{filepath.Join(data, "another-tls.json"), origin, bind, network},
		{data + "/../management-tls.json", origin, bind, network},
	} {
		if containerManagedTLSReceiver(data, tc.input, tc.origin, tc.bind, tc.network) {
			t.Fatalf("nonstandard container received managed certificate authority: %+v", tc)
		}
	}
}
