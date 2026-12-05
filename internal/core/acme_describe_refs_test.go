package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestACMEDescribeRefsNativeInstallationEnrolledRestart(t *testing.T) {
	g, p, v, old, d := acmeManagementFixture(t)
	cfg := old.data.input
	if _, e := v.EnableRecoveryStore(cfg.Binding, cfg.ID); e != nil {
		t.Fatal(e)
	}
	path, master := v.path, v.masterPath
	v.Close()
	reopened, e := OpenACMEVault(path, master, cfg.Binding)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	raw, _ := json.Marshal(cfg)
	input := filepath.Join(localPrivateDir(t), "enrolled.json")
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	native, e := OpenACMEInstallation(input, reopened)
	if e != nil {
		t.Fatalf("authenticated restart_locked refs must support pure native preview: %v", e)
	}
	defer native.Close()
	if e = g.InstallACME(p, native); e != nil {
		t.Fatal(e)
	}
	review, e := g.PreviewACME(context.Background(), p, d)
	if e != nil || review.Executable {
		t.Fatal("pure enrolled preview", e)
	}
	if _, e = reopened.Lease(cfg.Binding, cfg.Account); e == nil {
		t.Fatal("metadata unlocked generic signer")
	}
	cfg.ID = "wrong-install"
	raw, _ = json.Marshal(cfg)
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if wrong, e := OpenACMEInstallation(input, reopened); e == nil || wrong != nil {
		t.Fatal("installation rebinding accepted")
	}
}
