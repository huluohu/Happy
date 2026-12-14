package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
)

func TestManagementTLSCustodyVerifiesActualSealedBundle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	other := filepath.Join(t.TempDir(), "different-state")
	for _, root := range []string{dir, other} {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
	}
	origin, bundle, ca, err := managementTLSCustodyPaths(dir, "127.0.0.1:16666")
	if err != nil {
		t.Fatal(err)
	}
	tlsA, caA, _ := nativeManagementTLSFixture(t, dir, true)
	tlsB, caB, _ := nativeManagementTLSFixture(t, other, true)
	copyInto := func(src, out string) {
		t.Helper()
		raw, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyInto(tlsA, bundle)
	copyInto(caA, ca)
	if err := runManagementTLSCheck([]string{"--data=" + dir, "--listen=127.0.0.1:16666"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := inspectNativeManagementTLS(dir, &out); err != nil || out.String() != "happy-native-management-tls-v1:verified\n" {
		t.Fatal("native check refused valid pair or exposed unexpected output")
	}
	first, err := core.LoadManagementTLS(bundle, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	// A replacement after shell admission cannot substitute the checked
	// chain: the serving path must verify the newly loaded sealed handle.
	copyInto(tlsB, bundle)
	out.Reset()
	if inspectNativeManagementTLS(dir, &out) == nil || out.Len() != 0 {
		t.Fatal("substituted key pair was confirmed")
	}
	next, err := core.LoadManagementTLS(bundle, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if first.VerifyPrivateTrustCA(ca) != nil || next.VerifyPrivateTrustCA(ca) == nil {
		t.Fatal("bundle replacement bypassed the trust check")
	}
	copyInto(caB, ca)
	if next.VerifyPrivateTrustCA(ca) != nil || first.VerifyPrivateTrustCA(ca) == nil {
		t.Fatal("wrong CA accepted")
	}
	link := filepath.Join(dir, "alias.pem")
	if err := os.Symlink(ca, link); err != nil {
		t.Fatal(err)
	}
	if next.VerifyPrivateTrustCA(link) == nil {
		t.Fatal("symlink CA accepted")
	}
	if err := os.Chmod(ca, 0644); err != nil {
		t.Fatal(err)
	}
	if next.VerifyPrivateTrustCA(ca) == nil {
		t.Fatal("nonprivate CA accepted")
	}
}

func TestManagementTLSCustodyRefusesBroadOrAmbiguousInputs(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--data=" + dir, "--listen=0.0.0.0:16666"},
		{"--data=" + dir, "--listen=127.0.0.1:016666"},
		{"--data=" + dir, "--listen=127.0.0.1:16666", "--listen=127.0.0.1:16667"},
		{"--data=" + dir, "--listen=127.0.0.1:16666", "--management-ca=/etc/ssl/certs/root.pem"},
		{"--data=relative", "--listen=127.0.0.1:16666"},
		{"--data=" + dir, "--listen=127.0.0.1:16666"}, // missing fixed files
	} {
		if runManagementTLSCheck(args) == nil {
			t.Fatalf("accepted disallowed or absent local custodies")
		}
	}
}

func TestNativeTLSCheckRejectsMixedRoles(t *testing.T) {
	original := os.Args
	defer func() { os.Args = original }()
	for _, args := range [][]string{
		{"happy", nativeTLSCheckFlag, "--listen=127.0.0.1:16666"},
		{"happy", nativeTLSCheckFlag, nativeTLSCheckFlag},
		{"happy", "--healthcheck", nativeTLSCheckFlag},
		{"happy", nativeTLSCheckFlag, "--data=/other"},
	} {
		os.Args = args
		if run() != errManagementTLSCustody {
			t.Fatal("mixed role was not rejected before startup")
		}
	}
}
