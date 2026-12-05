package main

import (
	"happy.local/happy/internal/core"
	"path/filepath"
	"testing"
)

func TestPasskeyStartupExplicitMetadataOnly(t *testing.T) {
	if e := configurePasskeyStartup(nil, "", ""); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		origin, rp string
		valid      bool
	}{{"https://happy.example.test", "happy.example.test", true}, {"http://localhost:8080", "localhost", true}, {"https://happy.example.test", "", false}, {"", "happy.example.test", false}, {"https://happy.example.test/", "happy.example.test", false}, {"https://happy.example.test", "example.test", false}, {"http://happy.example.test", "happy.example.test", false}, {"https://127.0.0.1", "127.0.0.1", false}} {
		t.Run(tc.origin+tc.rp, func(t *testing.T) {
			g, e := core.Open(filepath.Join(t.TempDir(), "state.json"))
			if e != nil {
				t.Fatal(e)
			}
			defer g.Close()
			e = configurePasskeyStartup(g, tc.origin, tc.rp)
			if (e == nil) != tc.valid {
				t.Fatal(e)
			}
			if !tc.valid && g.PasskeyOrigin() != "" {
				t.Fatal("partial config activated")
			}
		})
	}
}

func TestPasskeyNativeAuthorityKeepsExactLoopbackBoundary(t *testing.T) {
	for _, tc := range []struct {
		listen, container, network, origin, rp string
		valid                                  bool
	}{{"127.0.0.1:16666", "", "", "", "", true}, {"127.0.0.1:16666", "", "", "http://localhost:16666", "localhost", true}, {"127.0.0.1:16666", "", "", "http://localhost:16667", "localhost", false}, {"127.0.0.1:16666", "0.0.0.0:16666", "", "http://localhost:16666", "localhost", false}, {"127.0.0.1:16666", "", "10.0.0.0/24", "http://localhost:16666", "localhost", false}, {"127.0.0.1:16666", "", "", "https://localhost:16666", "localhost", false}, {"127.0.0.1:16666", "", "", "http://localhost:16666/", "localhost", false}, {"127.0.0.1:16666", "", "", "http://localhost:16666", "", false}, {"localhost:16666", "", "", "http://localhost:16666", "localhost", false}} {
		authority, e := passkeyNativeAuthority(tc.listen, tc.container, tc.network, tc.origin, tc.rp)
		if (e == nil) != tc.valid {
			t.Fatalf("boundary %+v: %v", tc, e)
		}
		if tc.valid && tc.origin != "" && authority != "localhost:16666" {
			t.Fatal(authority)
		}
	}
}
