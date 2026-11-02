package core

import (
	"happy.local/happy/internal/identity"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const syntheticAccountPolicy = `{"version":1,"source":"project synthetic fixture","license":"CC0 test data","entries":["synthetic known blocked value"]}`

func TestExplicitPasswordPolicyLoadIsBoundedAndDoesNotFollowLinks(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("policy file descriptor/link safety not qualified on this platform")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	if e := os.WriteFile(path, []byte(syntheticAccountPolicy), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := LoadAccountPolicy(path)
	if e != nil || len(p.Info().Fingerprint) != 64 {
		t.Fatal("explicit policy unavailable", e)
	}
	link := filepath.Join(dir, "link.json")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadAccountPolicy(link); e == nil {
		t.Fatal("policy symlink followed")
	}
	hard := filepath.Join(dir, "hard.json")
	if e = os.Link(path, hard); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadAccountPolicy(hard); e == nil {
		t.Fatal("hard-linked policy accepted")
	}
	os.Remove(hard)
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadAccountPolicy(path); e == nil {
		t.Fatal("nonprivate policy accepted")
	}
	os.Chmod(path, 0600)
	if e = os.WriteFile(path, []byte(strings.Repeat("x", (4<<20)+1)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadAccountPolicy(path); e == nil {
		t.Fatal("oversized policy admitted")
	}
	if _, e = LoadAccountPolicy(filepath.Join(dir, "missing")); e == nil {
		t.Fatal("missing policy admitted")
	}
}

func TestGatewayPolicyIsExplicitAndAbsentDoesNotInventAdmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	b := fixtureIdentity(t)
	if e = g.installIdentity(b); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "policy-owner-session")
	if e != nil {
		t.Fatal(e)
	}
	list, e := g.ReadAccounts(p)
	if e != nil || list.CanWriteCredentials || list.PasswordPolicy != nil {
		t.Fatal("missing policy silently enabled credential writes", e)
	}
	g.Close()
	policy, e := identity.ParsePasswordPolicy([]byte(syntheticAccountPolicy))
	if e != nil {
		t.Fatal(e)
	}
	g, e = OpenWithOptions(path, OpenOptions{PasswordPolicy: policy})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "explicit-policy-session")
	if e != nil {
		t.Fatal(e)
	}
	list, e = g.ReadAccounts(p)
	if e != nil || !list.CanWriteCredentials || list.PasswordPolicy == nil || list.PasswordPolicy.Source != "project synthetic fixture" {
		t.Fatal("explicit policy provenance not reflected", e)
	}
}
