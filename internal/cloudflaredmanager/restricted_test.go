package cloudflaredmanager

import (
	"context"
	"os"
	"testing"
)

func TestRestrictedCandidateActualOfflineAndOfficialSeparation(t *testing.T) {
	path := os.Getenv("HAPPY_TEST_RESTRICTED_CLOUDFLARED_BINARY")
	if path == "" {
		t.Skip("explicit reviewed modified fixture absent")
	}
	st, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	in := Installation{BinaryPath: path, Custody: func(f *os.File) bool {
		actual, e := f.Stat()
		return e == nil && os.SameFile(st, actual) && actual.Mode().Perm() == 0500
	}}
	if c, e := Open(context.Background(), in); e == nil {
		c.Close(context.Background())
		t.Fatal("modified binary entered official allowlist")
	}
	c, e := OpenRestricted(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close(context.Background())
	m := c.Metadata()
	if !m.Modified || m.CandidateSourceCommit != "9c29d765a3b39d86e0f41da77f1a95aedb0f0bc9" || m.Version != "2026.11.0-happy-localonly.2" || m.SHA256 != "f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec" || m.LiveQualified {
		t.Fatal(m)
	}
	if e := c.ValidateIngress(context.Background(), Definition{TunnelID: "4e222215-c633-4a5e-83e4-a193c639c44f", Hostname: "fixture.example", Origin: "http://127.0.0.1:23001", OriginHost: "business.test:23001"}); e != nil {
		t.Fatal(e)
	}
	if e := c.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := c.ValidateIngress(context.Background(), Definition{}); e == nil {
		t.Fatal("closed component accepted")
	}
}
