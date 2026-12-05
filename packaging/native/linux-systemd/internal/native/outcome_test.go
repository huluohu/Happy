package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestOutcomeUnknownSurvivesCustodySync(t *testing.T) {
	for _, kind := range []string{"filesync", "dirsync"} {
		t.Run(kind, func(t *testing.T) {
			c, f := testCustody(t)
			f.fail = kind
			f.failPath = ProductionPaths().Control
			tx := Transaction{Format: "happy-transaction-v1", ID: "tx-uncertain", Owner: goodOwner(), Attempts: []Attempt{}}
			e := writeRecord(c, "transaction.json", tx)
			if !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatal("sync uncertainty lost", e)
			}
			if !errors.Is(fmt.Errorf("wrapped: %w", e), ErrOutcomeUnknown) {
				t.Fatal("wrapped marker lost")
			}
		})
	}
	if errors.Is(errors.New("durability_uncertain"), ErrOutcomeUnknown) {
		t.Fatal("message text classified uncertainty")
	}
}
func TestInstallDistinguishesUnknownManagerFromKnownPartial(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		h, _, b := installHost(t)
		h.managerErr = errors.New("known rejection before manager effect")
		want := "install_partial"
		if unknown {
			h.managerErr = uncertainOutcome(context.DeadlineExceeded)
			want = "install_unknown"
		}
		out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
		if e == nil || errors.Is(e, ErrOutcomeUnknown) != unknown || out.Status != want {
			t.Fatalf("%+v %v", out, e)
		}
	}
}
func TestUnknownInitialOwnershipSyncIsTyped(t *testing.T) {
	f := emptyInstallationFS(t)
	f.fail = "dirsync"
	f.failPath = "/var/lib"
	_, e := openOwnedFS(f, ProductionPaths(), goodOwner(), NewInstall, nil)
	if !errors.Is(e, ErrOutcomeUnknown) {
		t.Fatal(e)
	}
	if _, e = f.Stat(ProductionPaths().Control); errors.Is(e, os.ErrNotExist) {
		t.Fatal("test did not cross creation boundary")
	}
}

func TestOutcomeManagerExecutionClassification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		unknown bool
	}{
		{"not-started", &commandExecutionError{Cause: context.DeadlineExceeded}, false},
		{"started-timeout", &commandExecutionError{Started: true, Cause: context.DeadlineExceeded}, true},
		{"started-lost-response", &commandExecutionError{Started: true, Cause: errors.New("lost response")}, true},
		{"precheck-refusal", errors.New("not trusted"), false},
		{"success", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := managerMutationError(tc.err); errors.Is(e, ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("%v", e)
			}
		})
	}
}
func TestOutcomeStageFinalSyncPreservesUnknown(t *testing.T) {
	for _, target := range []string{"release-publish", "archive-removal"} {
		t.Run(target, func(t *testing.T) {
			c, f := testCustody(t)
			raw, _ := fixtureBundle(t, "amd64")
			b, e := verifyBytes(t, raw, hashBytes(raw))
			if e != nil {
				t.Fatal(e)
			}
			armed := false
			f.mutate = func(event string) {
				if target == "release-publish" && strings.HasPrefix(event, "rename:"+c.paths.Releases+"/") || target == "archive-removal" && strings.HasPrefix(event, "remove:"+c.paths.Control+"/.archive-") {
					armed = true
					f.mutate = nil
					f.fail = "dirsync"
					f.failPath = c.paths.Releases
					if target == "archive-removal" {
						f.failPath = c.paths.Control
					}
				}
			}
			_, e = c.Stage(b)
			if !armed || !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatalf("armed=%v err=%v", armed, e)
			}
		})
	}
}
func TestOutcomeTerminalArchiveSyncPreservesUnknown(t *testing.T) {
	for _, target := range []string{"history-publish", "pending-removal"} {
		t.Run(target, func(t *testing.T) {
			c, f := testCustody(t)
			tx := Transaction{Format: "happy-transaction-v1", ID: "tx-terminal", Owner: goodOwner(), Phase: "completed", TerminalStatus: "stopped_same_release", Attempts: []Attempt{}}
			if e := writeRecord(c, "transaction.json", tx); e != nil {
				t.Fatal(e)
			}
			armed := false
			f.mutate = func(event string) {
				if target == "history-publish" && event == "rename:"+c.paths.Control+"/transactions/tx-terminal.json" || target == "pending-removal" && event == "remove:"+c.paths.Control+"/transaction.json" {
					armed = true
					f.mutate = nil
					f.fail = "dirsync"
					f.failPath = c.paths.Control
				}
			}
			if e := c.ArchiveTerminal(tx); !armed || !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatalf("armed=%v err=%v", armed, e)
			}
		})
	}
}

type unobservedManagerHost struct{ *taskHost }

func (h *unobservedManagerHost) Observe(ctx context.Context) (HostSnapshot, error) {
	if len(h.actions) > 0 {
		return HostSnapshot{}, errors.New("observation unavailable after manager effect")
	}
	return h.taskHost.Observe(ctx)
}
func TestOutcomeUnobservedManagerResultIsUnknown(t *testing.T) {
	t.Run("install", func(t *testing.T) {
		h, _, b := installHost(t)
		out, e := Install(context.Background(), &unobservedManagerHost{h}, InstallRequest{Bundle: b, ServiceUser: "happy"})
		if !errors.Is(e, ErrOutcomeUnknown) || out.Status != "install_unknown" {
			t.Fatalf("%+v %v", out, e)
		}
	})
	t.Run("stop", func(t *testing.T) {
		h, _, _ := readyStopHost(t, true)
		out, e := Stop(context.Background(), &unobservedManagerHost{h})
		if !errors.Is(e, ErrOutcomeUnknown) || out.Status != "stop_unknown" {
			t.Fatalf("%+v %v", out, e)
		}
	})
}

func TestOutcomeInitialCustodyEffectClassification(t *testing.T) {
	for _, tc := range []struct {
		name, fail, path string
		changed, unknown bool
	}{
		{"write-before-refusal", "mkdir", ProductionPaths().Control, false, false},
		{"first-mkdir-metadata", "mkdir-metadata", ProductionPaths().Control, true, false},
		{"created-root-later-failure", "create", "/.pending-", true, false},
		{"created-root-sync-unknown", "dirsync", "/var/lib", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := emptyInstallationFS(t)
			f.fail = tc.fail
			f.failPath = tc.path
			_, e := openOwnedFS(f, ProductionPaths(), goodOwner(), NewInstall, nil)
			if e == nil || errors.Is(e, ErrChangesApplied) != tc.changed || errors.Is(e, ErrOutcomeUnknown) != tc.unknown {
				t.Fatalf("changed=%v unknown=%v err=%v", errors.Is(e, ErrChangesApplied), errors.Is(e, ErrOutcomeUnknown), e)
			}
			_, se := f.Stat(ProductionPaths().Control)
			if (se == nil) != tc.changed {
				t.Fatalf("control-root existence does not match applied change: %v", se)
			}
		})
	}
}

type initialCustodyHost struct {
	*taskHost
	fs *fakeFS
}

func (h *initialCustodyHost) OpenOwned(context.Context, Paths, Owner, Purpose) (Custody, error) {
	return openOwnedFS(h.fs, ProductionPaths(), goodOwner(), NewInstall, nil)
}
func TestInstallInitialCustodyOutcomeClassification(t *testing.T) {
	for _, tc := range []struct{ name, fail, path, want string }{
		{"refusal", "mkdir", ProductionPaths().Control, "refused"},
		{"known-change", "mkdir-metadata", ProductionPaths().Control, "install_partial"},
		{"unknown", "dirsync", "/var/lib", "install_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _, b := installHost(t)
			f := emptyInstallationFS(t)
			f.fail = tc.fail
			f.failPath = tc.path
			out, e := Install(context.Background(), &initialCustodyHost{h, f}, InstallRequest{Bundle: b, ServiceUser: "happy"})
			if e == nil || out.Status != tc.want {
				t.Fatalf("%+v %v", out, e)
			}
		})
	}
}

func TestOutcomeRecordCreationEffectBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, fault                 string
		changed, unknown, published bool
	}{
		{"before-create", "create", false, false, false},
		{"created-metadata-failure", "create-metadata", true, false, false},
		{"created-rename-failure", "rename", true, false, false},
		{"created-sync-unknown", "filesync", true, true, false},
		{"published-dirsync-unknown", "dirsync", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, f := testCustody(t)
			f.fail = tc.fault
			f.failPath = c.paths.Control
			tx := Transaction{Format: "happy-transaction-v1", ID: "record-boundary", Owner: goodOwner(), Attempts: []Attempt{}}
			e := writeRecord(c, "transaction.json", tx)
			if e == nil || errors.Is(e, ErrChangesApplied) != tc.changed || errors.Is(e, ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("changed=%v unknown=%v err=%v", errors.Is(e, ErrChangesApplied), errors.Is(e, ErrOutcomeUnknown), e)
			}
			_, se := f.Stat(c.paths.Control + "/transaction.json")
			if (se == nil) != tc.published {
				t.Fatalf("published=%v err=%v", tc.published, se)
			}
			names, ne := f.Names(c.paths.Control)
			if ne != nil {
				t.Fatal(ne)
			}
			pending := 0
			for _, n := range names {
				if strings.HasPrefix(n, ".pending-") {
					pending++
				}
			}
			wantPending := tc.changed && !tc.published
			if (pending > 0) != wantPending {
				t.Fatalf("pending evidence=%d want present=%v", pending, wantPending)
			}
		})
	}
}
