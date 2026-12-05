package native

import (
	"context"
	"os"
	"path"
	"testing"
)

func TestRetainedReuseNeverInitializesOrAdopts(t *testing.T) {
	for _, bad := range []string{"", "wrong-id", "missing-receipt", "changed-uid", "missing-intent", "changed-tombstone"} {
		t.Run(bad, func(t *testing.T) {
			h, b := retainedFixture(t)
			before := retainedBytes(t, h)
			removed, e := Uninstall(context.Background(), h)
			if e != nil {
				t.Fatal(removed, e)
			}
			id := publicGate(t, h.transitionHost).InstallID
			switch bad {
			case "wrong-id":
				id = "foreign"
			case "missing-receipt":
				p, _ := h.fs.resolve(ProductionPaths().Control + "/receipt.json")
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
			case "changed-uid":
				h.snap.Account.UID++
			case "missing-intent":
				p, _ := h.fs.resolve(path.Join(ProductionPaths().Control, removalIntentName(removed.TransactionID, b.ManifestSHA256)))
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
			case "changed-tombstone":
				p, _ := h.fs.resolve(path.Join(ProductionPaths().Control, "transactions/retained-"+removed.TransactionID+".json"))
				if e := os.WriteFile(p, []byte(`{"format":"foreign"}`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			h.events = nil
			out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id})
			if bad != "" {
				if e == nil {
					t.Fatal("unknown retained identity adopted")
				}
				return
			}
			if e != nil || out.Status != "installed_stopped" || out.RequiresInitialization || out.ManagementReady {
				t.Fatal(out, e)
			}
			for _, a := range h.actions {
				if a == ManagerStart || a == ManagerEnable {
					t.Fatal("reuse started", a)
				}
			}
			assertRetained(t, h, before)
		})
	}
}
func TestRetainedReusePartialInstallAndTerminalRetry(t *testing.T) {
	for _, boundary := range []string{"gate", "unit", "receipt", "archive"} {
		t.Run(boundary, func(t *testing.T) {
			h, b := retainedFixture(t)
			removed, e := Uninstall(context.Background(), h)
			if e != nil {
				t.Fatal(removed, e)
			}
			id := publicGate(t, h.transitionHost).InstallID
			h.fs.fail = "rename"
			switch boundary {
			case "gate":
				h.fs.failPath = "/activation.json"
			case "unit":
				h.fs.failPath = "/happy.service"
			case "receipt":
				h.fs.failPath = "/receipt.json"
			case "archive":
				h.fs.failPath = "/transactions/"
			}
			out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id})
			if e == nil || out.TransactionID == "" {
				t.Fatal(out, e)
			}
			txid := out.TransactionID
			h.fs.fail = ""
			rec, re := Reconcile(context.Background(), h, txid)
			if re != nil {
				t.Fatal(rec, re)
			}
			for _, action := range rec.AllowedActions {
				if action == FinishUninstall {
					t.Fatal("retained reinstall advertised initial cancellation")
				}
			}
			out, e = Settle(context.Background(), h, SettleRequest{TransactionID: txid, Action: FinishInstall, Bundle: b})
			if e != nil || out.Status != "installed_stopped" || out.RequiresInitialization {
				t.Fatal(out, e)
			}
			out, e = Settle(context.Background(), h, SettleRequest{TransactionID: txid, Action: FinishInstall})
			if e != nil || out.Status != "installed_stopped" {
				t.Fatal(out, e)
			}
			if _, e = Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id}); e == nil {
				t.Fatal("reused source replayed")
			}
		})
	}
}
func TestRetainedReuseForwardEvidenceAndClosedOrigin(t *testing.T) {
	h, old := retainedFixture(t)
	next := nextBundle(t, old.Manifest)
	if out, e := Uninstall(context.Background(), h); e != nil {
		t.Fatal(out, e)
	}
	id := publicGate(t, h.transitionHost).InstallID
	h.fs.fail = "rename"
	h.fs.failPath = "/activation.json"
	out, e := Install(context.Background(), h, InstallRequest{Bundle: next, ServiceUser: "happy", ReuseRetainedID: id})
	if e == nil || out.TransactionID == "" {
		t.Fatal(out, e)
	}
	h.fs.fail = ""
	tx := pendingTx(t, h.transitionHost)
	for _, kind := range []string{"missing", "wrong-id", "duplicate", "wrong-position", "wrong-action", "observed", "ordinary", "changed-old"} {
		t.Run(kind, func(t *testing.T) {
			bad := tx
			bad.Attempts = append([]Attempt{}, tx.Attempts...)
			switch kind {
			case "missing":
				bad.Attempts = bad.Attempts[1:]
			case "wrong-id":
				bad.Attempts[0].Intent = "reuse-retained:../foreign"
			case "duplicate":
				bad.Attempts = append(bad.Attempts, bad.Attempts[0])
			case "wrong-position":
				bad.Attempts[0], bad.Attempts[1] = bad.Attempts[1], bad.Attempts[0]
			case "wrong-action":
				bad.Attempts[0].Action = StartSelected
			case "observed":
				bad.Attempts[0].ObservedOutcome = "completed"
			case "ordinary":
				bad.OldRelease = ReleaseIdentity{}
				bad.OldUnitSHA256 = ""
			case "changed-old":
				bad.OldRelease.ID = "other"
			}
			v, e := h.ReadOwned(context.Background(), ProductionPaths(), goodOwner())
			if e != nil {
				t.Fatal(e)
			}
			if kind == "changed-old" {
				if _, _, e = reuseSource(v, bad); e == nil {
					t.Fatal("changed origin")
				}
			} else if validateRecord("transaction.json", mustJSON(bad)) == nil {
				t.Fatal("invalid origin", kind)
			}
		})
	}
	out, e = Settle(context.Background(), h, SettleRequest{TransactionID: tx.ID, Action: FinishInstall, Bundle: next})
	if e != nil || out.Status != "installed_stopped" {
		t.Fatal(out, e)
	}
}
func TestRetainedReuseDurabilityRequiresHeldLockAndExactReceipts(t *testing.T) {
	h, b := retainedFixture(t)
	if out, e := Uninstall(context.Background(), h); e != nil {
		t.Fatal(out, e)
	}
	id := publicGate(t, h.transitionHost).InstallID
	h.fail = ManagerReload
	out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id})
	if e == nil || out.TransactionID == "" {
		t.Fatal(out, e)
	}
	h.fail = ""
	c, e := h.OpenOwned(context.Background(), ProductionPaths(), goodOwner(), RetainedReuse)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	tx := pendingTx(t, h.transitionHost)
	r, e := c.VerifyRelease(tx.NewRelease)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.EstablishInstallDurability(r, tx.NewUnitSHA256); e == nil {
		t.Fatal("missing state lock accepted")
	}
	l, e := c.LockExistingState()
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if e = c.EstablishInstallDurability(r, tx.NewUnitSHA256); e != nil {
		t.Fatal(e)
	}
	receipt := installedReceipt(t, c.(*ownedCustody))
	receipt.Release.ID = "wrong"
	if e = writeRecord(c, "receipt.json", receipt); e != nil {
		t.Fatal(e)
	}
	if e = c.EstablishInstallDurability(r, tx.NewUnitSHA256); e == nil {
		t.Fatal("wrong old receipt accepted")
	}
}
func TestRetainedReusePreflightIsReadOnly(t *testing.T) {
	h, b := retainedFixture(t)
	if out, e := Uninstall(context.Background(), h); e != nil {
		t.Fatal(out, e)
	}
	id := publicGate(t, h.transitionHost).InstallID
	h.events = nil
	h.fs.events = nil
	out, e := Preflight(context.Background(), h, "install", InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id})
	if e != nil || out.Status != "preflight_passed" {
		t.Fatal(out, e)
	}
	assertReadOnly(t, h)
}
