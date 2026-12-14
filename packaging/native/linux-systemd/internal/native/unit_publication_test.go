package native

import (
	"context"
	"errors"
	"os"
	"path"
	"testing"
)

// Insert another owner's unit during the final publish, after the read and
// the custody check. Neither an identical payload nor a successful write of
// the private temporary file gives the installer permission to replace it.
func TestFirstInstallUnitPublication(t *testing.T) {
	for _, scenario := range []string{"foreign", "identical", "dirsync"} {
		t.Run(scenario, func(t *testing.T) {
			h, f, b := installHost(t)
			p := ProductionPaths()
			want, err := RenderUnit(bundleRelease(b), goodOwner())
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "foreign" {
				want = []byte("independently installed")
			}
			var inserted os.FileInfo
			name, err := f.resolve(p.Unit)
			if err != nil {
				t.Fatal(err)
			}
			reached := false
			f.mutate = func(event string) {
				if event != "rename:"+p.Unit {
					return
				}
				f.mutate = nil
				reached = true
				if scenario == "dirsync" {
					f.fail, f.failPath = "dirsync", path.Dir(p.Unit)
					return
				}
				putTest(t, f, p.Unit, want, 0644)
				inserted, err = os.Lstat(name)
				if err != nil {
					t.Fatal(err)
				}
			}
			out, err := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
			if !reached || !errors.Is(err, ErrChangesApplied) || out.TransactionID == "" || len(h.actions) != 0 || out.ManagementReady || out.BootEnabled {
				t.Fatalf("unexpected installer outcome %+v %v actions %v", out, err, h.actions)
			}
			if scenario == "dirsync" {
				if !errors.Is(err, ErrOutcomeUnknown) || out.Status != "install_unknown" {
					t.Fatal(out, err)
				}
			} else if errors.Is(err, ErrOutcomeUnknown) || out.Status != "install_partial" {
				t.Fatal(out, err)
			}
			got, err := os.ReadFile(name)
			if err != nil || string(got) != string(want) {
				t.Fatal("unit changed or removed", err)
			}
			if inserted != nil {
				current, err := os.Lstat(name)
				if err != nil || !os.SameFile(inserted, current) {
					t.Fatal("racing inode replaced", err)
				}
			}
			if _, err = f.Stat(path.Join(p.Control, "receipt.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected receipt", err)
			}
			raw, err := readBounded(f, p.Activation, 16<<10)
			var gate Activation
			if err != nil || decodeClosed(raw, 16<<10, &gate) != nil || gate.State != "blocked" || gate.CandidateMayHaveRun {
				t.Fatal("gate opened")
			}
		})
	}
}

func TestRetainedInstallUnitPublication(t *testing.T) {
	h, b := retainedFixture(t)
	before := retainedBytes(t, h)
	if _, err := Uninstall(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	id := publicGate(t, h.transitionHost).InstallID
	h.actions = nil
	p := ProductionPaths()
	reached := false
	h.fs.mutate = func(event string) {
		if event != "rename:"+p.Unit {
			return
		}
		h.fs.mutate = nil
		reached = true
		putTest(t, h.fs, p.Unit, []byte("foreign unit"), 0644)
	}
	out, err := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy", ReuseRetainedID: id})
	if !reached || !errors.Is(err, ErrChangesApplied) || out.Status != "install_partial" || out.TransactionID == "" || len(h.actions) != 0 {
		t.Fatal("retained publication not refused", out, err, h.actions)
	}
	raw, err := readBounded(h.fs, p.Unit, 64<<10)
	if err != nil || string(raw) != "foreign unit" {
		t.Fatal("racing unit lost", err)
	}
	if gate := publicGate(t, h.transitionHost); gate.State != "blocked" || gate.CandidateMayHaveRun {
		t.Fatal("gate opened")
	}
	assertRetained(t, h, before)
}
