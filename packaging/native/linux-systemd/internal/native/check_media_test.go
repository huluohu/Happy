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
		case "late-stage":
			putTest(h.t, h.fs, path.Join(ProductionPaths().Data, ".folders-enrollment-incomplete"), []byte(h.registration), 0600)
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
	for _, mode := range []string{"stable", "absent", "app-only", "running", "replace", "lock", "boot", "mount", "account", "missing", "wrong", "read-only", "unavailable", "short", "conflicting-stage", "late-stage", "stage-without-registration"} {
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
			if mode != "absent" && mode != "stage-without-registration" {
				putTest(t, base.fs, path.Join(ProductionPaths().Data, upgradeFolderRegistration), []byte(reg), 0600)
			}
			if mode == "conflicting-stage" || mode == "stage-without-registration" {
				putTest(t, base.fs, path.Join(ProductionPaths().Data, ".folders-enrollment-incomplete"), []byte(reg), 0600)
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
			case "conflicting-stage", "stage-without-registration":
				if h.calls != 0 || result.Code != "registration_unavailable" {
					t.Fatal(result, h.calls)
				}
			case "late-stage":
				if h.calls != 2 || result.Code != "observation_changed" {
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
			if strings.Contains(mode, "stage") {
				raw, e := readBounded(base.fs, path.Join(ProductionPaths().Data, ".folders-enrollment-incomplete"), 4096)
				if e != nil || string(raw) != reg {
					t.Fatal("stage was not preserved", e)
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

func TestCheckEnrolledMediaOriginalReceipt(t *testing.T) {
	for _, mode := range []string{"stable", "other-registration", "empty", "malformed", "running", "replace", "lock", "mount"} {
		t.Run(mode, func(t *testing.T) {
			base, _ := transitionFixture(t)
			reg := `{"store":"fs-` + strings.Repeat("1", 32) + `","owner":"` + strings.Repeat("2", 64) + `","epoch":"` + strings.Repeat("3", 64) + `","largeMediaProfile":"mounted-media-v1","mediaRoot":"/private-fixture"}`
			pin := digest([]byte(reg))
			wantCalls := 2
			switch mode {
			case "other-registration":
				reg = strings.Replace(reg, "private-fixture", "other-fixture", 1)
				wantCalls = 0
			case "empty":
				pin = ""
				wantCalls = 0
			case "malformed":
				pin = strings.ToUpper(pin)
				wantCalls = 0
			case "running":
				base.snap.Unit.MainPID = 77
				base.snap.StoppedVerified = false
				wantCalls = 0
			}
			putTest(t, base.fs, path.Join(ProductionPaths().Data, upgradeFolderRegistration), []byte(reg), 0600)
			h := &checkedMediaHost{base, t, reg, mode, 0}
			before := publicGate(t, base)
			got, err := CheckEnrolledMediaForRegistration(context.Background(), h, pin)
			if mode == "stable" {
				if err != nil || got.Status != "verified" || !got.RegistrationMatched || got.Receipt != strings.Repeat("a", 64) {
					t.Fatal(got, err)
				}
			} else if err == nil || got.Status != "refused" || got.RegistrationMatched || got.Receipt != "" {
				t.Fatal(got, err)
			}
			if mode == "other-registration" && got.Code != "registration_mismatch" {
				t.Fatal(got)
			}
			if h.calls != wantCalls || !reflect.DeepEqual(before, publicGate(t, base)) || len(h.actions) != 0 || len(h.fs.locks) != 0 {
				t.Fatal("probe or controller changed", h.calls, h.actions)
			}
			wire, e := json.Marshal(got)
			if e != nil || pin != "" && strings.Contains(string(wire), pin) || strings.Contains(string(wire), "fixture") {
				t.Fatal("private input exposed")
			}
		})
	}
}
