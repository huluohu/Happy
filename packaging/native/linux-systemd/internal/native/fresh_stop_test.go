// The existing owned test host exercises the exact controller entry without
// invoking a system manager, creating real users, or reading operator data.
package native

import (
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

type changingFreshStopObservation struct {
	ControllerHost
	calls int
}

func (h *changingFreshStopObservation) Observe(ctx context.Context) (HostSnapshot, error) {
	got, err := h.ControllerHost.Observe(ctx)
	h.calls++
	if h.calls == 3 {
		got.Unit.Job = "42"
	}
	return got, err
}

func TestStopBeforeFirstOwnerDoesNotCreatePendingTransaction(t *testing.T) {
	for _, mode := range []string{"fresh", "partial-policy", "pending-owner", "occupied", "foreign-unit", "observation-drift"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			base, _, bundle := installHost(t)
			fs := emptyInstallationFS(t)
			initial := &initialTransitionHost{&transitionHost{taskHost: base, fs: fs}}
			if out, err := Install(ctx, initial, InstallRequest{Bundle: bundle, ServiceUser: "happy"}); err != nil ||
				out.Status != "installed_initialization_required" {
				t.Fatal(out, err)
			}
			h := &retainedHost{initial.transitionHost}
			data := ProductionPaths().Data
			switch mode {
			case "partial-policy":
				putTest(t, fs, path.Join(data, "password-policy.json"), []byte("owned fixture policy"), 0600)
			case "pending-owner":
				putTest(t, fs, path.Join(data, "state.json.identity-pending"), []byte("owned pending marker"), 0600)
			case "occupied":
				h.snap.Unit.Job = "42"
			case "foreign-unit":
				p, err := fs.resolve(ProductionPaths().Unit)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(p, []byte("# changed owned fixture unit\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			files, err := fs.Names(data)
			if err != nil {
				t.Fatal(err)
			}
			gate := publicGate(t, h.transitionHost)
			h.actions, h.events, fs.events = nil, nil, nil

			var stopHost ControllerHost = h
			if mode == "observation-drift" {
				stopHost = &changingFreshStopObservation{ControllerHost: h}
			}
			stopped, err := Stop(ctx, stopHost)
			if mode == "fresh" {
				if err != nil || stopped.Status != "stopped_same_release" || !stopped.RequiresInitialization ||
					stopped.BootEnabled || stopped.StopStatus != "verified_stopped" {
					t.Fatal(stopped, err)
				}
			} else if err == nil || stopped.Status == "stopped_same_release" {
				t.Fatal("unverified fresh state was treated as stopped", stopped, err)
			}
			if stopped.TransactionID != "" || len(stopped.AllowedActions) != 0 || len(h.actions) != 0 {
				t.Fatal("fresh stop initiated a manager effect or recovery transaction", stopped, h.actions)
			}
			for _, event := range fs.events {
				for _, prefix := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
					if strings.HasPrefix(event, prefix) {
						t.Fatal("fresh stop mutates the installation", event)
					}
				}
			}
			if _, err = fs.Stat(path.Join(ProductionPaths().Control, "transaction.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a new pending transaction blocks first owner", err)
			}
			if _, err = fs.Stat(path.Join(data, "state.json.lock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("fresh stop created a product lock", err)
			}
			if names, err := fs.Names(data); err != nil || !slices.Equal(names, files) {
				t.Fatal("application files changed", names, err)
			}
			if publicGate(t, h.transitionHost) != gate {
				t.Fatal("fresh stop changed the selected release or gate")
			}
			if mode == "fresh" {
				if review, err := ReviewFirstOwner(ctx, h, bundle); err != nil || review.Status != "stopped_fresh_install_reviewed" {
					t.Fatal(review, err)
				}
			}
		})
	}
}
