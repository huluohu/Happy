package native

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBaiduExplicitUnitSwitchAndRecoveryDoNotRepeatUnknownReload(t *testing.T) {
	for _, tc := range []struct {
		name, verb, phase, want string
		failReload              bool
	}{
		{"select once", "select", "switch_prepared", "selected", false},
		{"lost reload stays issued", "select", "switch_prepared", "", true},
		{"ordinary recovery only observes", "check", "select_reload_issued", "selected", false},
		{"explicit rollback original only", "rollback", "select_reload_issued", "restored", false},
		{"unknown rollback can only be checked", "check", "rollback_reload_issued", "restored", false},
		{"lost rollback write can be checked", "check", "rollback_write_intent", "restored", false},
		{"rollback intent never issued reload permits explicit continuation", "rollback", "rollback_write_intent", "restored", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			mark := func(phase string) error { events = append(events, phase); return nil }
			publish := func(managed bool) error {
				if managed {
					events = append(events, "write-static")
				} else {
					events = append(events, "write-original")
				}
				return nil
			}
			reload := func(managed bool) error {
				events = append(events, "reload")
				if tc.failReload {
					return errors.New("owned-lost-reload")
				}
				return nil
			}
			observe := func(managed bool) error {
				events = append(events, "observe")
				return nil
			}
			finish := func(managed bool) error {
				if managed {
					events = append(events, "selected")
				} else {
					events = append(events, "restored")
				}
				return nil
			}
			err := baiduDriveUnitSwitch(tc.verb, tc.phase, baiduUnitSwitchCalls{mark, publish, reload, observe, finish})
			if (err != nil) != tc.failReload {
				t.Fatal("unexpected result", err)
			}
			var want []string
			switch tc.name {
			case "select once":
				want = []string{"select_write_intent", "write-static", "select_reload_issued", "reload", "observe", "selected"}
			case "lost reload stays issued":
				want = []string{"select_write_intent", "write-static", "select_reload_issued", "reload"}
			case "ordinary recovery only observes":
				want = []string{"observe", "selected"}
			case "explicit rollback original only", "rollback intent never issued reload permits explicit continuation":
				want = []string{"rollback_write_intent", "write-original", "rollback_reload_issued", "reload", "observe", "restored"}
			case "unknown rollback can only be checked", "lost rollback write can be checked":
				want = []string{"observe", "restored"}
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatalf("got %v want %v", events, want)
			}
		})
	}
}

func TestBaiduUnitSwitchRejectsReplayAndUnobservedIntent(t *testing.T) {
	never := func(string) error { t.Fatal("resumed a mutation without an explicit valid transition"); return nil }
	untouched := func(bool) error { t.Fatal("unsafe state reached side effects"); return nil }
	for _, x := range [][2]string{
		{"select", "select_reload_issued"},
		{"rollback", "rollback_reload_issued"},
		{"check", "select_write_intent"},
		{"check", "switch_prepared"},
		{"start", "select_reload_issued"},
		{"rollback", "management_ready"},
	} {
		if baiduDriveUnitSwitch(x[0], x[1], baiduUnitSwitchCalls{never, untouched, untouched, untouched, untouched}) == nil {
			t.Fatal("unsupported transition reported success", x)
		}
	}
}

func TestBaiduVariantOnlySameInstallSelectedUnitProjection(t *testing.T) {
	r, owner, p, a, _ := baiduOwnedOptInFixture(t)
	ordinary, err := RenderUnit(r, owner)
	if err != nil {
		t.Fatal(err)
	}
	managed, err := renderBaiduManagedOptInUnit(r, owner)
	if err != nil {
		t.Fatal(err)
	}
	stock := InstallationReceipt{Format: "happy-installation-v1", InstallID: p.InstallID,
		Owner: owner, Release: releaseIdentity(r), UnitSHA256: digest(ordinary)}
	x := baiduSwitchAnchor{Format: "happy-baidu-unit-switch-v1", TxID: "owned-unit-select", BootID: "owned-boot",
		Original: stock, Source: stock, ToManaged: true,
		OriginalGate:   Activation{InstallID: stock.InstallID, UnitSHA256: stock.UnitSHA256, UID: owner.UID, GID: owner.GID},
		ManagedUnitSHA: digest(managed), PolicySHA: digest([]byte("owned-proof")), ManagerSHA: a.ManagerSHA}
	tx := Transaction{Format: "happy-transaction-v1", ID: x.TxID, Owner: owner, Operation: baiduSwitchOperation,
		OldUnitSHA256: stock.UnitSHA256, NewUnitSHA256: x.ManagedUnitSHA,
		SelectedRelease: stock.Release, NewRelease: stock.Release, GateState: "blocked"}
	if !validateBaiduSwitchTransaction(tx, x, r, ordinary, managed) {
		t.Fatal("same retained installation refused")
	}
	if validateTransaction(tx, owner) == nil {
		t.Fatal("ordinary lifecycle could adopt the special transaction")
	}
	changed := x
	changed.Source.InstallID = "other-install"
	if validateBaiduSwitchTransaction(tx, changed, r, ordinary, managed) {
		t.Fatal("other installation admitted")
	}
	boot := tx
	boot.DesiredBoot = true
	if validateBaiduSwitchTransaction(boot, x, r, ordinary, managed) {
		t.Fatal("static boot association admitted")
	}
	stop := x
	stop.ToManaged = false
	stop.PolicySHA, stop.ManagerSHA = "", ""
	stop.Source.UnitSHA256 = stop.ManagedUnitSHA
	stop.OriginalGate.UnitSHA256 = stop.Source.UnitSHA256
	tx.NewUnitSHA256 = stock.UnitSHA256
	if !validateBaiduSwitchTransaction(tx, stop, r, ordinary, managed) {
		t.Fatal("no-approval-path rollback of original static source refused")
	}
}

func TestBaiduRollbackKeepsBothHashesUntilExactOrdinaryReadBack(t *testing.T) {
	x := baiduSwitchAnchor{Original: InstallationReceipt{UnitSHA256: digest([]byte("stock"))}, ManagedUnitSHA: digest([]byte("static"))}
	if _, err := baiduProvedProjectionReceipt(x, false, x.ManagedUnitSHA); err == nil {
		t.Fatal("remaining static file would have yielded stock receipt")
	}
	receipt, err := baiduProvedProjectionReceipt(x, false, x.Original.UnitSHA256)
	if err != nil || receipt != x.Original {
		t.Fatal("exact restored stock bytes did not match original receipt")
	}
}

func TestBaiduStaticRollbackChecksOnDiskUnitAndLoadedUnitSeparately(t *testing.T) {
	for _, managerApplied := range []bool{true, false} {
		name := "lost reload before effect"
		if managerApplied {
			name = "lost reload after effect"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			unitPath, loadedPath, pendingPath := filepath.Join(root, "happy.service"), filepath.Join(root, "loaded"), filepath.Join(root, "transaction.json")
			stock, selected := []byte("owned disabled original unit"), []byte("owned static selected unit")
			write := func(p string, b []byte) {
				t.Helper()
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			read := func(p string) []byte {
				t.Helper()
				b, e := os.ReadFile(p)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			tx := Transaction{Phase: "switch_prepared", OldUnitSHA256: digest(stock), NewUnitSHA256: digest(selected), Attempts: []Attempt{}}
			x := baiduSwitchAnchor{Original: InstallationReceipt{UnitSHA256: tx.OldUnitSHA256}, ManagedUnitSHA: tx.NewUnitSHA256}
			write(unitPath, selected)
			write(loadedPath, selected)
			write(pendingPath, mustJSON(tx))
			reloads := 0
			finished := false
			readTx := func() (Transaction, error) {
				var got Transaction
				e := decodeClosed(read(pendingPath), transactionLimit, &got)
				return got, e
			}
			calls := baiduUnitSwitchCalls{
				mark: func(phase string) error {
					q, e := readTx()
					if e != nil {
						return e
					}
					write(pendingPath, mustJSON(baiduUnitSwitchMarked(q, phase)))
					return nil
				},
				publish: func(managed bool) error {
					q, e := readTx()
					if e != nil {
						return e
					}
					if managed || !managerOwnsUnitContent(digest(read(unitPath)), q.NewUnitSHA256, true, q.OldUnitSHA256) {
						return errors.New("on-disk selected unit anchor was stripped before write")
					}
					write(unitPath, stock)
					return nil
				},
				reload: func(managed bool) error {
					reloads++
					if managed {
						t.Fatal("rollback tried to select the managed variant")
					}
					if managerApplied {
						write(loadedPath, read(unitPath))
					}
					return errors.New("lost controlled manager reply")
				},
				observe: func(managed bool) error {
					if managed || digest(read(unitPath)) != x.Original.UnitSHA256 || digest(read(loadedPath)) != x.Original.UnitSHA256 {
						return errors.New("original projection is not both on disk and loaded")
					}
					return nil
				},
				finish: func(managed bool) error {
					r, e := baiduProvedProjectionReceipt(x, managed, digest(read(unitPath)))
					if e != nil {
						return e
					}
					q, e := readTx()
					if e != nil {
						return e
					}
					q.NewUnitSHA256 = r.UnitSHA256
					write(pendingPath, mustJSON(q))
					finished = true
					return nil
				},
			}
			if baiduDriveUnitSwitch("rollback", tx.Phase, calls) == nil {
				t.Fatal("lost reload was claimed")
			}
			after, e := readTx()
			if e != nil || after.Phase != "rollback_reload_issued" || after.NewUnitSHA256 != x.ManagedUnitSHA ||
				after.OldUnitSHA256 != x.Original.UnitSHA256 || reloads != 1 || finished {
				t.Fatalf("lost reload lost pending authorization or hashes: %+v, reload count %d, %v", after, reloads, e)
			}
			e = baiduDriveUnitSwitch("check", after.Phase, calls)
			if (e == nil) != managerApplied || finished != managerApplied || reloads != 1 {
				t.Fatalf("reconciliation guessed or repeated effect: completed=%v reloads=%d err=%v", finished, reloads, e)
			}
		})
	}
}
