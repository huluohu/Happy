package native

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func baiduSelectedTestUnit() UnitSnapshot {
	return UnitSnapshot{LoadState: "loaded", FragmentPath: ProductionPaths().Unit, UnitFileState: "static",
		MainPID: 1002, ControlGroup: baiduFixedCgroup, ActiveState: "active", SubState: "running"}
}

func TestBaiduHeldSelectedStartNoWritesAfterFailedOrUnknownManagerStart(t *testing.T) {
	for _, mode := range []string{"failed", "unknown reply", "stopped", "aborted continuation", "ordinary owned snapshot with no witness"} {
		t.Run(mode, func(t *testing.T) {
			starts, next := 0, 0
			x := &baiduHeldSelectedStart{}
			start := func(context.Context) (UnitSnapshot, error) {
				starts++
				s := baiduSelectedTestUnit()
				switch mode {
				case "failed", "unknown reply":
					return s, errors.New("fixture start result not accepted")
				case "stopped":
					s.ActiveState, s.SubState, s.MainPID = "inactive", "dead", 0
				}
				return s, nil
			}
			proceed := func(context.Context, UnitSnapshot) error { next++; return errBaiduSelectedStartRefused }
			if x.run(t.Context(), start, proceed) == nil {
				t.Fatal("unproved start succeeded")
			}
			if x.run(t.Context(), start, proceed) == nil || starts != 1 {
				t.Fatal("start was dispatched more than once")
			}
			want := 0
			if mode == "ordinary owned snapshot with no witness" || mode == "aborted continuation" {
				want = 1
			}
			if next != want {
				t.Fatalf("unexpected continuation calls: %d want %d", next, want)
			}
		})
	}
}

func TestBaiduHeldSelectedStartSequenceKeepsOriginalSession(t *testing.T) {
	for _, mode := range []string{"exact", "missing witness", "unknown write", "publisher saw no witness", "pid reused", "wrong executable", "manager changed"} {
		t.Run(mode, func(t *testing.T) {
			events := []string{}
			appendEvent := func(s string) { events = append(events, s) }
			rec, _, _ := baiduRootReceiptFixture()
			root := rec.Original
			start := baiduSelectedTestUnit()
			ready := ProcessTuple{PID: uint64(root.MainPID), StartTime: root.MainStart, ExeInode: 99,
				ExeSHA256: root.ProductSHA, UID: root.UID, GID: root.GID, ControlGroup: root.Cgroup, OwnedByMainPID: true}
			if mode == "pid reused" {
				ready.StartTime++
			}
			if mode == "wrong executable" {
				ready.ExeSHA256 = root.LauncherSHA
			}
			session := baiduRootStartupSession{
				attest: func(context.Context) (baiduRootStartupObservation, error) {
					appendEvent("witness")
					if mode == "missing witness" {
						return baiduRootStartupObservation{}, errBaiduRootWitnessRefused
					}
					return root, nil
				},
				confirmProduct: func(_ context.Context, a baiduRootStartupObservation, p ProcessTuple) error {
					appendEvent("same session final")
					if mode == "manager changed" || a != root || p != ready {
						return errBaiduRootWitnessRefused
					}
					return nil
				},
			}
			err := baiduBindRootSelectedReadiness(t.Context(), start, session,
				func(q context.Context, attest func(context.Context) (baiduRootStartupObservation, error)) error {
					if mode == "publisher saw no witness" {
						return nil
					}
					if _, e := attest(q); e != nil {
						return e
					}
					appendEvent("write receipt")
					if mode == "unknown write" {
						return errBaiduRootReceiptUnknown
					}
					return nil
				}, func(_ context.Context, a baiduRootStartupObservation) (ProcessTuple, error) {
					appendEvent("read health")
					if a != root {
						t.Fatal("wrong original in readiness")
					}
					return ready, nil
				})
			want := map[string][]string{
				"exact":           {"witness", "write receipt", "read health", "same session final"},
				"missing witness": {"witness"}, "unknown write": {"witness", "write receipt"}, "publisher saw no witness": {},
				"pid reused":       {"witness", "write receipt", "read health"},
				"wrong executable": {"witness", "write receipt", "read health"},
				"manager changed":  {"witness", "write receipt", "read health", "same session final"},
			}[mode]
			if (err == nil) != (mode == "exact") || !reflect.DeepEqual(events, want) {
				t.Fatalf("err=%v, observed order=%v, expected %v", err, events, want)
			}
		})
	}
}

func TestBaiduSelectedProductUsesSameExplicitUnitAndArgv(t *testing.T) {
	r, _ := httpsProfileFixture()
	product := []byte(r.Directory + "/happy\x00baidu-managed-start\x00")
	if !exactBaiduProductArguments(product, r) || exactProcessArguments(product, r) {
		t.Fatal("selected product was interpreted as ordinary management")
	}
	if exactBaiduProductArguments(append(append([]byte(nil), product...), []byte("--other\x00")...), r) {
		t.Fatal("extra argv admitted")
	}
	u := baiduSelectedTestUnit()
	if validateBaiduSelectedUnit(u) != nil || validateOwnedUnit(u) == nil {
		t.Fatal("static variant did not remain separate")
	}
	u.UnitFileState = "enabled"
	if validateBaiduSelectedUnit(u) == nil {
		t.Fatal("boot association admitted to the manually approved variant")
	}
}
