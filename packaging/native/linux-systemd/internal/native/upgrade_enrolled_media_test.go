package native

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type reloadMediaUpgradeFixture struct {
	*transitionHost
	reloaded        bool
	observed        int
	initiallyAbsent bool
}

func (h *reloadMediaUpgradeFixture) InspectUpgradeUserMediaAsService(_ context.Context, _ Release, _ Owner) (string, error) {
	h.observed++
	if h.reloaded {
		// A different backing mount becomes visible while the candidate unit
		// is reloaded. The previously observed receipt is no longer current.
		return strings.Repeat("b", 64), nil
	}
	if h.initiallyAbsent {
		return "", nil
	}
	return strings.Repeat("a", 64), nil
}

func TestUpgradeRefusesMediaReboundDuringManagerReload(t *testing.T) {
	testUpgradeMediaChangeDuringReload(t, false)
}

func TestUpgradeRefusesNewMediaDuringManagerReload(t *testing.T) {
	testUpgradeMediaChangeDuringReload(t, true)
}

func testUpgradeMediaChangeDuringReload(t *testing.T, initiallyAbsent bool) {
	t.Helper()
	ctx := context.Background()
	h, previous := transitionFixture(t)
	mock := &reloadMediaUpgradeFixture{transitionHost: h, initiallyAbsent: initiallyAbsent}
	if out, err := Start(ctx, mock, true); err != nil || !out.ManagementReady {
		t.Fatalf("old release did not reach ready: %+v %v", out, err)
	}
	h.actions = nil
	h.onAction = func(action ManagerAction) {
		if action == ManagerReload {
			mock.reloaded = true
		}
	}
	out, err := Upgrade(ctx, mock, nextBundle(t, previous.Manifest))
	if !errors.Is(err, ErrChangesApplied) || !errors.Is(err, errUpgradeUserMediaUnverified) ||
		out.ManagementReady || out.BootEnabled || !mock.reloaded || mock.observed != 3 ||
		slices.Contains(h.actions, ManagerStart) || slices.Contains(h.actions, ManagerEnable) {
		t.Fatalf("candidate acquired start or boot authority for a stale user-media receipt: outcome=%+v err=%v reloaded=%v observations=%d actions=%v",
			out, err, mock.reloaded, mock.observed, h.actions)
	}
	tx := pendingTx(t, h)
	prior := releaseIdentity(bundleRelease(previous))
	if tx.Phase != "selection_intent" || tx.SelectedRelease != prior || tx.CandidateMayHaveRun || tx.BackupReceipt == "" || tx.GateState != "blocked" {
		t.Fatalf("lost cold backup or granted candidate: %+v", tx)
	}
	if gate := publicGate(t, h); gate.State != "blocked" {
		t.Fatalf("published activation gate was not blocked: %+v", gate)
	}
	rec, err := Reconcile(ctx, mock, out.TransactionID)
	if err != nil || !slices.Contains(rec.AllowedActions, RestoreOldSelection) || slices.Contains(rec.AllowedActions, StartSelected) {
		t.Fatalf("refused transition did not expose old-only recovery: %+v %v", rec, err)
	}
	if refused, err := Settle(ctx, mock, SettleRequest{TransactionID: out.TransactionID, Action: StartSelected}); err == nil || refused.ManagementReady {
		t.Fatalf("direct settlement authorized refused candidate: %+v %v", refused, err)
	}
	restored, err := Settle(ctx, mock, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection})
	if err != nil || restored.Status != "aborted_before_candidate" || restored.ManagementReady || restored.BootEnabled ||
		publicGate(t, h).ReleaseID != prior.ID || publicGate(t, h).State != "selected" ||
		validateStoppedObservation(h.snap) != nil || h.snap.Unit.UnitFileState != "disabled" || mock.observed != 3 ||
		slices.Contains(h.actions, ManagerStart) || slices.Contains(h.actions, ManagerEnable) {
		t.Fatalf("old selection not restored stopped without media checks: %+v %v actions=%v", restored, err, h.actions)
	}
}

type enrolledMediaUpgradeFixture struct {
	*transitionHost
	t           *testing.T
	observed    int
	checkResult error
	changeToken bool
	noMedia     bool
	target      ReleaseIdentity
}

func (h *enrolledMediaUpgradeFixture) InspectUpgradeUserMediaAsService(_ context.Context, r Release, owner Owner) (string, error) {
	h.observed++
	if releaseIdentity(r) != h.target || owner != goodOwner() ||
		validateStoppedObservation(h.snap) != nil || h.snap.Unit.UnitFileState != "disabled" {
		h.t.Fatal("media-only command ran without the exact verified stopped candidate")
	}
	if h.checkResult != nil {
		return "", h.checkResult
	}
	if h.noMedia {
		return "", nil
	}
	if h.observed == 2 && h.changeToken {
		return strings.Repeat("b", 64), nil
	}
	return strings.Repeat("a", 64), nil
}

func TestUpgradeOnlyMediaCheckPreservesColdControlBoundary(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		changeToken bool
		noMedia     bool
	}{
		{"verified", nil, false, false},
		{"no configured media", nil, false, true},
		{"receipt changed after verified backup", errUpgradeUserMediaUnverified, true, false},
		{"bad enrolled media", errUpgradeUserMediaUnverified, false, false},
		{"missing command on old target", errUpgradeUserMediaUnavailable, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			h, previous := transitionFixture(t)
			next := nextBundle(t, previous.Manifest)
			mock := &enrolledMediaUpgradeFixture{transitionHost: h, t: t, changeToken: tc.changeToken, noMedia: tc.noMedia, target: releaseIdentity(bundleRelease(next))}
			if !tc.changeToken {
				mock.checkResult = tc.err
			}
			if out, err := Start(ctx, mock, true); err != nil || !out.ManagementReady || !out.BootEnabled || mock.observed != 0 {
				t.Fatalf("ordinary management restart touched external media: %+v %v", out, err)
			}
			h.events, h.actions = nil, nil
			out, err := Upgrade(ctx, mock, next)
			count := 1
			if tc.err == nil {
				count = 3
			} else if tc.changeToken {
				count = 2
			}
			if mock.observed != count {
				t.Fatalf("upgrade-specific observation count = %d", mock.observed)
			}
			if tc.err == nil {
				if err != nil || !out.ManagementReady {
					t.Fatalf("proved cold media did not allow existing upgrade gates: %+v %v", out, err)
				}
				return
			}
			if !errors.Is(err, ErrChangesApplied) || !errors.Is(err, tc.err) || out.Code != tc.err.Error() ||
				out.ManagementReady || out.BootEnabled || out.TransactionID == "" {
				t.Fatalf("media failure lost its status or changed authority: %+v %v", out, err)
			}
			if !reflect.DeepEqual(h.actions, []ManagerAction{ManagerDisable, ManagerStop}) {
				t.Fatalf("candidate manager action before external gate: %v", h.actions)
			}
			tx := pendingTx(t, h)
			if tc.changeToken {
				if tx.Phase != "backup_verified" || tx.BackupReceipt == "" || tx.CandidateMayHaveRun || tx.SelectedRelease != releaseIdentity(bundleRelease(previous)) {
					t.Fatalf("bad post-backup refusal: %+v", tx)
				}
				// The failed second media observation must preserve a usable way
				// back to the old release without relying on that external disk.
				prior := releaseIdentity(bundleRelease(previous))
				data := path.Join(ProductionPaths().Data, "state.json")
				before, err := readBounded(h.fs, data, 1024)
				if err != nil {
					t.Fatal(err)
				}
				rec, err := Reconcile(ctx, mock, out.TransactionID)
				if err != nil || !slices.Contains(rec.AllowedActions, RestoreOldSelection) || mock.observed != 2 {
					t.Fatalf("safe restore action unavailable or touched media: %+v %v (%d media checks)", rec, err, mock.observed)
				}
				restored, err := Settle(ctx, mock, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection})
				if err != nil || restored.Status != "aborted_before_candidate" || restored.ManagementReady || restored.BootEnabled ||
					publicGate(t, h).ReleaseID != prior.ID || publicGate(t, h).State != "selected" ||
					validateStoppedObservation(h.snap) != nil || h.snap.Unit.UnitFileState != "disabled" || mock.observed != 2 {
					t.Fatalf("restore did not leave old release selected and stopped: %+v %v (media checks %d)", restored, err, mock.observed)
				}
				after, err := readBounded(h.fs, data, 1024)
				if err != nil || string(after) != string(before) {
					t.Fatalf("restore rewrote app state: %v", err)
				}
				managed, err := Start(ctx, mock, false)
				if err != nil || !managed.ManagementReady || managed.BootEnabled || h.snap.Unit.UnitFileState != "disabled" ||
					publicGate(t, h).ReleaseID != prior.ID || mock.observed != 2 || slices.Contains(h.actions, ManagerEnable) {
					t.Fatalf("explicit old-release management start failed, turned on boot or accessed media: %+v %v (media checks %d, actions %v)", managed, err, mock.observed, h.actions)
				}
				return
			}
			if tx.Phase != "stopped" || tx.CandidateMayHaveRun || tx.BackupReceipt != "" ||
				tx.SelectedRelease != releaseIdentity(bundleRelease(previous)) || tx.StoppedInventorySHA256 == "" {
				t.Fatalf("candidate applied or backup claimed: %+v", tx)
			}
			if _, err := h.fs.Stat(path.Join(ProductionPaths().Control, "backups", tx.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unverified external storage triggered an application backup")
			}
		})
	}
}

func TestUpgradeFolderRegistrationSkipsOnlyKnownAppLocalState(t *testing.T) {
	h, _ := transitionFixture(t)
	p := path.Join(ProductionPaths().Data, "file-folders-enrolled-v1.json")
	no, err := upgradeFolderCheckNeeded(h.fs, goodOwner())
	if no != "" || err != nil {
		t.Fatal(no, err)
	}
	rec := upgradeFolderRecord{Store: "fs-0123456789abcdef0123456789abcdef", Owner: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 64)}
	raw, _ := json.Marshal(rec)
	putTest(t, h.fs, p, raw, 0600)
	for _, variant := range []string{
		strings.Replace(string(raw), `"owner":`, `"Owner":`, 1),
		strings.Replace(string(raw), `"owner":`, `"owner":"`+strings.Repeat("a", 64)+`","owner":`, 1),
		strings.TrimSuffix(string(raw), "}") + `,"mediaRoot":""}`,
		strings.TrimSuffix(string(raw), "}") + `,"largeMediaProfile":""}`,
		strings.TrimSuffix(string(raw), "}") + `,"unexpected":false}`,
	} {
		if upgradeAppOnlyFolder([]byte(variant)) {
			t.Fatalf("unrecognized record skipped mount check: %s", variant)
		}
	}
	no, err = upgradeFolderCheckNeeded(h.fs, goodOwner())
	if no != "" || err != nil {
		t.Fatal(no, err)
	}
	external := struct {
		upgradeFolderRecord
		MediaRoot string `json:"mediaRoot"`
	}{rec, "/owned/synthetic-media"}
	raw, _ = json.Marshal(external)
	physical, err := h.fs.resolve(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(physical, raw, 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := upgradeFolderCheckNeeded(h.fs, goodOwner())
	if pin != digest(raw) || err != nil {
		t.Fatal(pin, err)
	}
	for _, v := range []struct {
		raw string
		err error
	}{
		{"Usage: unknown command", errUpgradeUserMediaUnavailable},
		{"{\"status\":\"media_unverified\"}\n", errUpgradeUserMediaUnverified},
		{`{"status":"media_unverified","receipt":""}`, errUpgradeUserMediaUnavailable},
		{`{"status":"media_unverified","status":"media_unverified"}`, errUpgradeUserMediaUnavailable},
		{`{"Status":"media_unverified"}`, errUpgradeUserMediaUnavailable},
		{`{"status":"verified","receipt":"` + strings.Repeat("a", 64) + `","extra":false}`, errUpgradeUserMediaUnavailable},
		{`{"status":"verified","receipt":"` + strings.Repeat("a", 64) + `","receipt":"` + strings.Repeat("a", 64) + `"}`, errUpgradeUserMediaUnavailable},
		{"{\"status\":\"verified\",\"receipt\":\"" + strings.Repeat("a", 64) + "\"}\n", nil},
		{`{"status":"media_unverified"}`, errUpgradeUserMediaUnverified},
		{`{"status":"verified"}`, errUpgradeUserMediaUnavailable},
		{`{"status":"verified","receipt":"` + strings.Repeat("a", 64) + `"}`, nil},
	} {
		if _, err := parseUpgradeUserMediaObservation([]byte(v.raw)); err != v.err {
			t.Fatal(v.raw, err)
		}
	}
}
