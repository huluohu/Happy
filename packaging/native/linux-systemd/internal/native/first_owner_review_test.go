package native

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"testing"
)

func TestReviewFirstOwnerBindsApprovedFreshSelectionWithoutReadingOwnerData(t *testing.T) {
	h, b := retainedFixture(t)
	h.fs.events = nil
	got, err := ReviewFirstOwner(context.Background(), h, b)
	want := releaseIdentity(bundleRelease(b))
	if err != nil || got != (FirstOwnerReview{Status: "stopped_fresh_install_reviewed",
		ServiceUser: "happy", Binary: path.Join(want.Directory, "happy"), BinarySHA256: want.BinarySHA256}) {
		t.Fatal(got, err)
	}
	assertReadOnly(t, h)
	for _, event := range h.fs.events {
		if strings.HasPrefix(event, "open:"+ProductionPaths().Data+"/") {
			t.Fatal("first owner selection read private product data", event)
		}
	}
}

func TestReviewFirstOwnerRejectsReuseOrUnstoppedOrAnotherReviewedBundle(t *testing.T) {
	for _, kind := range []string{"reused", "enabled", "busy", "different_bundle"} {
		t.Run(kind, func(t *testing.T) {
			h, b := retainedFixture(t)
			switch kind {
			case "reused":
				// A retained install finishes with the same selected gate
				// and cleared retainedData as fresh. Its terminal evidence
				// is what prevents the old first-enrollment advice.
				var active Activation
				var receipt InstallationReceipt
				v, e := h.ReadOwned(context.Background(), ProductionPaths(), Owner{Name: h.snap.Account.Name, UID: h.snap.Account.UID, GID: h.snap.Account.GID})
				if e != nil || readRecord(v, "activation.json", &active) != nil || readRecord(v, "receipt.json", &receipt) != nil {
					t.Fatal("setup", e)
				}
				if active.State != "selected" || receipt.RetainedData {
					t.Fatal("old guide's selector would already refuse")
				}
				tx, _, e := readTransaction(v, active.TransactionID)
				if e != nil {
					t.Fatal(e)
				}
				tx.TerminalStatus = "installed_stopped"
				raw, e := json.Marshal(tx)
				if e != nil {
					t.Fatal(e)
				}
				archive := path.Join(ProductionPaths().Control, "transactions", active.TransactionID+".json")
				if e = h.fs.Remove(archive, false); e != nil {
					t.Fatal(e)
				}
				putTest(t, h.fs, archive, raw, 0600)
			case "enabled":
				h.snap.Unit.UnitFileState = "enabled"
			case "busy":
				h.snap.StoppedVerified = false
				h.snap.ProductProcessAbsent = false
			case "different_bundle":
				b = nextBundle(t, b.Manifest)
			}
			h.fs.events = nil
			got, err := ReviewFirstOwner(context.Background(), h, b)
			if !errors.Is(err, ErrUnavailable) || got.Status != "refused" || got.Binary != "" || got.ServiceUser != "" {
				t.Fatal(got, err)
			}
			assertReadOnly(t, h)
		})
	}
}

type changingFirstOwnerObservation struct {
	ControllerHost
	calls int
}

func (h *changingFirstOwnerObservation) Observe(ctx context.Context) (HostSnapshot, error) {
	out, err := h.ControllerHost.Observe(ctx)
	h.calls++
	if h.calls == 2 {
		out.Unit.UnitFileState = "enabled"
	}
	return out, err
}

func TestReviewFirstOwnerRefusesChangedStoppedObservationWithoutOutputPath(t *testing.T) {
	h, b := retainedFixture(t)
	h.fs.events = nil
	got, err := ReviewFirstOwner(context.Background(), &changingFirstOwnerObservation{ControllerHost: h}, b)
	if !errors.Is(err, ErrOutcomeUnknown) || got.Status != "unknown" || got.Binary != "" || got.ServiceUser != "" {
		t.Fatal(got, err)
	}
	assertReadOnly(t, h)
}
