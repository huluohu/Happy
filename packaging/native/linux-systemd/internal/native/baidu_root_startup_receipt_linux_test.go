package native

import (
	"errors"
	"os"
	"path"
	"strings"
	"testing"
)

func baiduRootReceiptFixture() (baiduRootStartupReceipt, Transaction, InstallationReceipt) {
	a := Activation{Format: "happy-activation-v1", InstallID: "installation-1", TransactionID: "tx-fixture-1",
		ReleaseID: "fixture", BinarySHA256: strings.Repeat("1", 64), HelperSHA256: strings.Repeat("2", 64),
		ManifestSHA256: strings.Repeat("3", 64), UnitSHA256: strings.Repeat("4", 64), UID: 1001, GID: 1001,
		BootID: "fixture-boot", State: "start-authorized", CandidateMayHaveRun: true}
	p := baiduRootStartupApproval{a.InstallID, a.TransactionID, a.BootID, strings.Repeat("5", 64),
		strings.Repeat("6", 64), strings.Repeat("7", 64), strings.Repeat("8", 64)}
	o := baiduRootStartupObservation{
		BootID: a.BootID, ManagerName: ":1.9", ManagerSHA: p.ManagerSHA, UnitSHA: a.UnitSHA256,
		LauncherSHA: a.HelperSHA256, ProductSHA: a.BinarySHA256, Cgroup: baiduFixedCgroup,
		UID: a.UID, GID: a.GID, ManagerPID: 1, MainPID: 1002, ManagerStart: 11, MainStart: 22,
		RootMountNS: 33, MainMountNS: 33, Active: "active", Sub: "running", Invocation: [16]byte{9}, DirectoryReadOnly: true,
		Directory: baiduCredentialDirPin{Device: 44, Inode: 55, Mount: 66, UID: 0, GID: 0, Mode: 0550},
		Profile:   baiduRootStartupLeaf{Device: 44, Inode: 77, Mount: 66, Links: 1, Size: 8, ChangedNS: 100, Mode: 0440},
		Key:       baiduRootStartupLeaf{Device: 44, Inode: 88, Mount: 66, Links: 1, Size: 7, ChangedNS: 100, Mode: 0440},
	}
	self := ReleaseIdentity{ID: a.ReleaseID, BinarySHA256: a.BinarySHA256, HelperSHA256: a.HelperSHA256, ManifestSHA256: a.ManifestSHA256}
	owner := Owner{Name: "owned-fixture", UID: a.UID, GID: a.GID}
	tx := Transaction{ID: a.TransactionID, Operation: "start", Phase: "start_intent", GateState: a.State,
		CandidateMayHaveRun: true, Owner: owner, NewRelease: self, SelectedRelease: self, NewUnitSHA256: a.UnitSHA256,
		Attempts: []Attempt{{Action: StartSelected, Intent: "start", ObservedOutcome: "issued-unknown"}}}
	i := InstallationReceipt{InstallID: a.InstallID, Owner: owner, Release: self, UnitSHA256: a.UnitSHA256}
	return baiduRootStartupReceipt{"happy-baidu-native-start-receipt-v1", a, p, o, 1000, 1000 + baiduRootStartupTTL}, tx, i
}

func TestBaiduRootReceiptOriginalPrivateAndLiveBinding(t *testing.T) {
	r, tx, i := baiduRootReceiptFixture()
	if !checkBaiduRootStartupPrivate(r.Activation, tx, i, r.Approval) ||
		!validateBaiduRootStartupReceipt(r, r.Original, r.IssuedBootNanos) {
		t.Fatal("exact held fixture refused")
	}
	for name, mutate := range map[string]func(*baiduRootStartupObservation){
		"stopped":                 func(o *baiduRootStartupObservation) { o.Active = "inactive"; o.Sub = "dead"; o.MainPID = 0 },
		"PID changed":             func(o *baiduRootStartupObservation) { o.MainPID++ },
		"PID reused":              func(o *baiduRootStartupObservation) { o.MainStart++ },
		"fresh invocation":        func(o *baiduRootStartupObservation) { o.Invocation[0]++ },
		"manager replaced":        func(o *baiduRootStartupObservation) { o.ManagerName = ":1.10" },
		"pending start or stop":   func(o *baiduRootStartupObservation) { o.Job++ },
		"same named unit changed": func(o *baiduRootStartupObservation) { o.UnitSHA = strings.Repeat("9", 64) },
		"mount replaced":          func(o *baiduRootStartupObservation) { o.Directory.Mount++ },
		"mount became writable":   func(o *baiduRootStartupObservation) { o.DirectoryReadOnly = false },
		"inode replaced":          func(o *baiduRootStartupObservation) { o.Directory.Inode++ },
		"mount namespace changed": func(o *baiduRootStartupObservation) { o.MainMountNS++ },
		"leaf changed":            func(o *baiduRootStartupObservation) { o.Profile.ChangedNS++ },
	} {
		t.Run(name, func(t *testing.T) {
			live := r.Original
			mutate(&live)
			if validateBaiduRootStartupReceipt(r, live, r.IssuedBootNanos) {
				t.Fatal("replacement admitted")
			}
		})
	}
	if validateBaiduRootStartupReceipt(r, r.Original, r.ExpiresBootNanos) ||
		validateBaiduRootStartupReceipt(r, r.Original, r.IssuedBootNanos-1) {
		t.Fatal("expired or future record admitted")
	}
	wrong := tx
	wrong.ID = "another-tx"
	if checkBaiduRootStartupPrivate(r.Activation, wrong, i, r.Approval) {
		t.Fatal("wrong transaction admitted")
	}
	wrong = tx
	wrong.DesiredBoot = true
	if checkBaiduRootStartupPrivate(r.Activation, wrong, i, r.Approval) {
		t.Fatal("unattested boot use admitted")
	}
}

func TestBaiduRootReceiptUnknownWriteNeverPromotesOrRetries(t *testing.T) {
	for _, mode := range []string{"normal", "stopped before marker", "stop after marker", "unknown marker", "unknown receipt"} {
		t.Run(mode, func(t *testing.T) {
			r, _, _ := baiduRootReceiptFixture()
			f := newFakeFS(t)
			control := ProductionPaths().Control
			marker, receipt, ok := baiduRootReceiptPaths(control, r.Activation.TransactionID)
			if !ok {
				t.Fatal("fixed private paths unavailable")
			}
			f.mutate = func(event string) {
				if mode == "unknown receipt" && event == "rename:"+receipt {
					f.fail = "dirsync"
					f.failPath = path.Dir(receipt)
				}
			}
			if mode == "unknown marker" {
				f.fail = "dirsync"
				f.failPath = path.Dir(marker)
			}
			checks := 0
			check := func() bool {
				checks++
				return mode != "stopped before marker" && !(mode == "stop after marker" && checks >= 2)
			}
			err := writeBaiduRootReceiptOnce(f, control, r, check)
			switch mode {
			case "normal":
				if err != nil || !readBaiduPrivateReceipt(f, receipt, mustJSON(r)) {
					t.Fatal("exact committed receipt unavailable")
				}
			case "stopped before marker", "stop after marker":
				if !errors.Is(err, errBaiduRootReceiptRefused) {
					t.Fatalf("got %v", err)
				}
			default:
				if !errors.Is(err, errBaiduRootReceiptUnknown) {
					t.Fatalf("got %v", err)
				}
			}
			if mode == "unknown receipt" && !readBaiduPrivateReceipt(f, receipt, mustJSON(r)) {
				t.Fatal("fixture did not lose the durability result after a visible rename")
			}
			if mode == "unknown marker" || mode == "stop after marker" {
				if _, err := f.Stat(receipt); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("receipt got written without a durable original live marker")
				}
			}
			if mode == "stopped before marker" {
				if _, err := f.Stat(marker); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("stopped fixture wrote intent")
				}
				return
			}
			f.fail = ""
			first := len(f.events)
			if err = writeBaiduRootReceiptOnce(f, control, r, func() bool { return true }); !errors.Is(err, errBaiduRootReceiptRefused) {
				t.Fatal("same transaction retried")
			}
			for _, e := range f.events[first:] {
				if strings.HasPrefix(e, "create:") || strings.HasPrefix(e, "rename:") || strings.HasPrefix(e, "remove:") || strings.Contains(e, "sync:") {
					t.Fatalf("duplicate attempted mutation: %s", e)
				}
			}
		})
	}
}

func TestBaiduProductReceivesExactCanonicalControllerReceipt(t *testing.T) {
	r, _, _ := baiduRootReceiptFixture()
	raw := mustJSON(r)
	got, err := decodeBaiduProductReceipt(raw, r.Activation)
	if err != nil || got != r {
		t.Fatal("original controller wire refused", err)
	}
	other := r.Activation
	other.TransactionID = "different-fixture"
	stale := r
	stale.Original.BootID = "another-boot"
	replaced := r
	replaced.Approval.TransactionID = "another-original-transaction"
	bad := []struct {
		name string
		raw  []byte
		a    Activation
	}{
		{"different transaction", raw, other},
		{"old original boot", mustJSON(stale), r.Activation},
		{"stale approval transaction", mustJSON(replaced), r.Activation},
		{"alias", []byte(strings.Replace(string(raw), `"Original":`, `"original":`, 1)), r.Activation},
		{"unknown", []byte(strings.Replace(string(raw), "{", `{"Unknown":true,`, 1)), r.Activation},
		{"duplicate", []byte(strings.Replace(string(raw), "{", `{"Format":"duplicate",`, 1)), r.Activation},
	}
	for _, v := range bad {
		t.Run(v.name, func(t *testing.T) {
			if _, err := decodeBaiduProductReceipt(v.raw, v.a); err == nil {
				t.Fatal("alternate controller wire accepted")
			}
		})
	}
}
