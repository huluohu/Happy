//go:build linux

package core

import (
	"encoding/json"
	"net"
	"os"
	"testing"

	"happy.local/happy/internal/identity"
)

// The issuer wire test starts this test-only helper to build actual persisted
// owner-approved state using the same operations as the management interface.
func TestNativePairedFrontendSeed(t *testing.T) {
	file := os.Getenv("HAPPY_PAIRED_FRONTEND_TEST_SEED")
	if file == "" {
		t.Skip("issuer wire witness did not supply its synthetic fixtures")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	var v struct {
		State, Listen         string
		Targets, Chains, Keys []string
	}
	if json.Unmarshal(raw, &v) != nil || len(v.Targets) != 3 || len(v.Chains) != 2 || len(v.Keys) != 2 {
		t.Fatal("invalid test seed request")
	}
	const user, password = "fixture-owner", "synthetic local native frontend fixture password"
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"local test","license":"CC0","entries":["synthetic forbidden value"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := OpenLocalIdentity(v.State, policy)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := local.Preview(LocalIdentityDraft{Operation: "initialize", Username: user, DisplayName: "Fixture owner"}, password)
	if err == nil {
		_, err = local.Execute(plan.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	g, err := Open(v.State)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	p, err := g.AuthenticateIdentity(user, password, NewID())
	if err != nil {
		t.Fatal(err)
	}

	certNames := []string{"owned-pair-cert", "neighbor-cert"}
	for i, name := range certNames {
		review, e := g.PreviewPublicCertificate(p, name, v.Chains[i], true)
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, review.ID, NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
	}
	hosts := []string{"owned.test", "edge.owned.test", "other.test"}
	names := []string{"owned-apex-route", "owned-child-route", "neighbor-route"}
	_, port, _ := net.SplitHostPort(v.Listen)
	for i, host := range hosts {
		review, e := g.Preview(p, Spec{Kind: "http", Name: names[i], Listen: v.Listen, HTTPHost: net.JoinHostPort(host, port), Target: v.Targets[i], Enabled: true})
		if e != nil {
			t.Fatal(e)
		}
		if j, e := g.Execute(p, review.ID, NewID()); e != nil || j.Status != "succeeded" {
			t.Fatal(j, e)
		}
	}
	status, _ := g.Snapshot(p)
	var certs []FrontendTLSCertificateDraft
	for i, name := range certNames {
		m, e := g.StageFrontendTLSMaterial(p, name, status.Version, []byte(v.Keys[i]))
		if e != nil {
			t.Fatal(e)
		}
		approved := hosts[:2]
		if i == 1 {
			approved = hosts[2:]
		}
		certs = append(certs, FrontendTLSCertificateDraft{Certificate: name, MaterialID: m.ID, Hosts: approved})
	}
	review, err := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: v.Listen, Version: status.Version, Enabled: true, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	if j, e := g.ExecuteFrontendTLS(p, review.ID, NewID()); e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
}

func TestNativePairedFrontendProfileIsolation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := dir + "/front.json"
	apex := "owned.test"
	a := "abababababababababababababababababababababababababababababababab"
	b := "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	for _, tc := range []struct {
		name   string
		update func([]nativeSharedACMESite)
		ok     bool
	}{
		{"exact sites", func([]nativeSharedACMESite) {}, true},
		{"inherits unapproved host", func(v []nativeSharedACMESite) { v[1].Share = "other.test" }, false},
		{"deeper alias", func(v []nativeSharedACMESite) { v[1].Host = "deep.edge.owned.test" }, false},
		{"extra wildcard host", func(v []nativeSharedACMESite) { v[1].Host = "*.owned.test" }, false},
		{"child second signer", func(v []nativeSharedACMESite) { v[1].TLSInput = dir + "/child.json" }, false},
		{"child second policy", func(v []nativeSharedACMESite) { v[1].DNS01 = dir + "/child-plan.json" }, false},
		{"child another fingerprint", func(v []nativeSharedACMESite) { v[1].Leaf = b }, false},
		{"third same signer file", func(v []nativeSharedACMESite) { v[2].TLSInput = v[0].TLSInput }, false},
		{"third same leaf", func(v []nativeSharedACMESite) { v[2].Leaf = a }, false},
		{"third silently covered", func(v []nativeSharedACMESite) { v[2].Host = "third.owned.test" }, false},
		{"apex permits private mapping", func(v []nativeSharedACMESite) { v[0].Mapping = dir + "/map" }, true},
		{"child may not map pair", func(v []nativeSharedACMESite) { v[1].Mapping = dir + "/map" }, false},
		{"unrelated site may not map", func(v []nativeSharedACMESite) { v[2].Mapping = dir + "/map" }, false},
		{"root is not a mapping directory", func(v []nativeSharedACMESite) { v[0].Mapping = "/" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sites := []nativeSharedACMESite{
				{Host: apex, Leaf: a, TLSInput: dir + "/pair.json", DNS01: dir + "/plan.json"},
				{Host: "edge.owned.test", Leaf: a, Share: apex},
				{Host: "other.test", Leaf: b, TLSInput: dir + "/other.json"},
			}
			tc.update(sites)
			raw, e := json.Marshal(map[string]any{"version": 2, "listen": "127.0.0.1:18443", "sites": sites})
			if e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if _, _, _, e := readNativeSharedTLS(path); (e == nil) != tc.ok {
				t.Fatalf("unexpected admission: %v", e)
			}
		})
	}
}
