package native

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"reflect"
	"strings"
	"testing"
)

type checkedMediaHost struct {
	*transitionHost
	t            *testing.T
	registration string
	mode         string
	calls        int
}

func (h *checkedMediaHost) inspectPinnedMedia(_ context.Context, r Release, o Owner, pin string) (string, error) {
	h.calls++
	if pin != digest([]byte(h.registration)) || o != goodOwner() || r.ID != publicGate(h.t, h.transitionHost).ReleaseID || len(h.fs.locks) == 0 {
		h.t.Fatal("probe not bound to stopped owner")
	}
	if h.calls == 2 {
		switch h.mode {
		case "replace", "lock":
			n := path.Join(ProductionPaths().Data, upgradeFolderRegistration)
			b := []byte(h.registration)
			if h.mode == "lock" {
				n = path.Join(ProductionPaths().Data, "state.json.lock")
				b = nil
			}
			putTest(h.t, h.fs, n+".new", b, 0600)
			if err := h.fs.Rename(n+".new", n, true); err != nil {
				h.t.Fatal(err)
			}
		case "boot":
			h.snap.BootID = "new-boot"
		case "mount":
			return strings.Repeat("b", 64), nil
		case "account":
			h.snap.Account.UID++
		case "missing", "wrong", "read-only":
			// All three are deliberately the same refusal from the product.
			return parseUpgradeUserMediaObservation([]byte(`{"status":"media_unverified"}`))
		case "unavailable":
			return "", errors.New("transport failed")
		case "short":
			return "x", nil
		}
	}
	return strings.Repeat("a", 64), nil
}
func TestCheckEnrolledMedia(t *testing.T) {
	for _, mode := range []string{"stable", "absent", "app-only", "running", "replace", "lock", "boot", "mount", "account", "missing", "wrong", "read-only", "unavailable", "short"} {
		t.Run(mode, func(t *testing.T) {
			base, _ := transitionFixture(t)
			b := upgradeFolderRecord{"fs-" + strings.Repeat("1", 32), strings.Repeat("2", 64), strings.Repeat("3", 64)}
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			reg := string(raw)
			if mode != "app-only" {
				reg = strings.TrimSuffix(reg, "}") + `,"largeMediaProfile":"mounted-media-v1","mediaRoot":"/private-fixture"}`
			}
			if mode != "absent" {
				putTest(t, base.fs, path.Join(ProductionPaths().Data, upgradeFolderRegistration), []byte(reg), 0600)
			}
			if mode == "running" {
				base.snap.Unit.MainPID = 77
				base.snap.StoppedVerified = false
			}
			h := &checkedMediaHost{base, t, reg, mode, 0}
			before := publicGate(t, base)
			gate, err := base.ReadOwned(context.Background(), ProductionPaths(), goodOwner())
			if err != nil {
				t.Fatal(err)
			}
			history, err := snapshotRecords(gate, before.TransactionID)
			if err != nil {
				t.Fatal(err)
			}
			result, err := CheckEnrolledMedia(context.Background(), h)
			if mode == "stable" {
				if err != nil || result.Status != "verified" || result.Code != "" || result.Receipt != strings.Repeat("a", 64) || h.calls != 2 {
					t.Fatal(result, err, h.calls)
				}
			} else if err == nil || result.Status != "refused" || result.Receipt != "" {
				t.Fatal(result, err)
			}
			switch mode {
			case "absent", "app-only", "running":
				if h.calls != 0 || result.Code != map[string]string{"absent": "not_enrolled", "app-only": "app_only", "running": "stopped_install_required"}[mode] {
					t.Fatal(result, h.calls)
				}
			case "missing", "wrong", "read-only":
				if result.Code != "media_unverified" {
					t.Fatal(result)
				}
			default:
				if h.calls != 2 {
					t.Fatal("probe not reached", h.calls)
				}
			}
			after, e := snapshotRecords(gate, before.TransactionID)
			if e != nil || !reflect.DeepEqual(history, after) || len(h.actions) != 0 || len(h.fs.locks) != 0 {
				t.Fatal("manager or controller changed", e, h.actions)
			}
			j, e := json.Marshal(result)
			if e != nil || strings.Contains(string(j), "private-fixture") || strings.Contains(string(j), "bootEnabled") || strings.Contains(string(j), "managementReady") {
				t.Fatal("unrelated observation exposed")
			}
		})
	}
}
