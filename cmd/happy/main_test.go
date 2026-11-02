package main

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"os"
	"path/filepath"
	"testing"
)

func TestManagementAddressMustBeCanonicalHighLoopback(t *testing.T) {
	for _, s := range []string{"127.0.0.1:80", "127.0.0.1:http", "127.0.0.1:016666", "0.0.0.0:16666", "127.0.0.1:65536"} {
		if validManagementAddress(s) {
			t.Fatal(s)
		}
	}
	if !validManagementAddress("127.0.0.1:16666") {
		t.Fatal("valid rejected")
	}
}

func TestUnavailableConfiguredPolicyKeepsEnrolledLoginAvailable(t *testing.T) {
	for _, kind := range []string{"missing", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "state.json")
			g, e := core.Open(path)
			if e != nil {
				t.Fatal(e)
			}
			g.Close()
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			var disk map[string]json.RawMessage
			if e = json.Unmarshal(raw, &disk); e != nil {
				t.Fatal(e)
			}
			verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic startup authentication phrase")
			if e != nil {
				t.Fatal(e)
			}
			book, e := identity.NewBook(identity.Account{Username: "startup-owner", DisplayName: "Startup owner", Role: "owner"}, verifier)
			if e != nil {
				t.Fatal(e)
			}
			disk["schema"] = json.RawMessage("3")
			disk["identity"], e = book.MarshalPrivate()
			if e != nil {
				t.Fatal(e)
			}
			raw, e = json.Marshal(disk)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); e != nil {
				t.Fatal(e)
			}
			policyPath := filepath.Join(dir, "password-policy.json")
			if kind == "malformed" {
				if e = os.WriteFile(policyPath, []byte(`{"broken":"synthetic input"}`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			g, e = openGatewayWithPolicy(path, policyPath)
			if e != nil {
				t.Fatal("admission policy failure prevented startup", e)
			}
			defer g.Close()
			p, e := g.AuthenticateIdentity("startup-owner", "synthetic startup authentication phrase", "startup-policy-session")
			if e != nil {
				t.Fatal("existing login blocked by policy failure", e)
			}
			list, e := g.ReadAccounts(p)
			if e != nil || list.CanWriteCredentials {
				t.Fatal("policy failure enabled writes or disabled reads", e)
			}
		})
	}
}
