package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/filebrowser"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFileInitializationSharedCompletionReserve(t *testing.T) {
	n, e := fileInitializationReserve()
	if e != nil || n > 16384 || n <= 0 {
		t.Fatal(n, e)
	}
	t.Logf("five-record encoded upper bound: %d / 16384 bytes", n)
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	g.fileCreate = func(string) (filebrowser.Storage, error) { return nil, errors.New("synthetic stop after guard") }
	_, _ = g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey())
	s := clone(g.state)
	j := s.Jobs[len(s.Jobs)-1]
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	s.Runtime = map[string]string{"pad": ""}
	raw, _ = json.Marshal(s)
	s.Runtime["pad"] = strings.Repeat("x", stateMaxBytes-stateRecoveryReserve-len(raw))
	raw, _ = json.Marshal(s)
	if len(raw) != stateMaxBytes-stateRecoveryReserve || fileInitializationCapacity(s, j) != nil || len(raw)+n > 8388608 {
		t.Fatal("near-limit admission")
	}
	s.Runtime["pad"] += "x"
	if fileInitializationCapacity(s, j) == nil {
		t.Fatal("capacity exceeded")
	}
}

func TestFileInitializationSharedCompletionReserveIndependentImages(t *testing.T) {
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	bound, e := fileInitializationReserve()
	if e != nil {
		t.Fatal(e)
	}
	for wols := 0; wols <= 4; wols++ {
		s := transferDiskFixture(t, 18)
		s.Schema = 19
		s.Version = wolMaxSafeInteger
		s.AppliedVersion = wolMaxSafeInteger
		s.Services = []Spec{}
		s.Jobs = []Job{}
		s.Audit = []Audit{}
		for i := 0; i < 4; i++ {
			j := Job{ID: fmt.Sprintf("%048x", i+1), PlanID: strings.Repeat("a", 48), Actor: strings.Repeat("\x00", 256), Digest: strings.Repeat("b", 64), Status: "running", At: at, Service: strings.Repeat("s", 48), Version: wolMaxSafeInteger, Operation: stunProbeOperation}
			if i < wols {
				c := *wolSpec().WOL
				c.MAC = fmt.Sprintf("02:11:22:33:44:%02x", i)
				c.InterfaceName = strings.Repeat("<", 63)
				c.Mode = "directed-broadcast"
				c.DestinationIPv4 = "192.168.44.255"
				j.Operation = wolSendOperation
				j.WOL = &WOLIntent{Ordinal: 10000, Review: WOLReview{Target: WOLTarget{Config: c, InterfaceIndex: 2147483647, PayloadBytes: 102, Datagrams: 1}, Frontier: WOLFrontier{Ordinal: 9999, UnknownCount: 9999, UnknownDigest: strings.Repeat("a", 64), LatestUnknownJobID: strings.Repeat("b", 48)}, UnknownAcknowledged: true}}
				j.Digest = digest(Spec{Kind: "wol", Name: j.Service, Enabled: true, WOL: &c})
			}
			s.Jobs = append(s.Jobs, j)
		}
		init := Job{Operation: fileInitializeOperation, ID: strings.Repeat("c", 48), PlanID: strings.Repeat("d", 48), Actor: strings.Repeat("\x00", 256), Digest: strings.Repeat("e", 64), Status: "running", Version: 0, At: at}
		s.Jobs = append(s.Jobs, init)
		guard := privateFilesGuard{1, "fs-" + strings.Repeat("f", 32), "initializing", init.PlanID, init.ID}
		s.PrivateFiles = &guard
		s.Keys[init.Actor+":"+fileInitKey()] = init.ID
		before, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		maximum := 0
		for mix := 0; mix < 256; mix++ {
			for initial := 0; initial < 3; initial++ {
				next := s
				next.Jobs = append([]Job{}, s.Jobs...)
				next.Audit = []Audit{}
				v := guard
				next.PrivateFiles = &v
				for i := 0; i < 5; i++ {
					status, code, action := "succeeded", "", next.Jobs[i].Operation
					choice := initial
					if i < 4 {
						choice = (mix >> (i * 2)) & 3
					}
					switch choice {
					case 1:
						status = "unknown"
						code = "persistence_uncertain"
					case 2:
						status = "unknown"
						code = "interrupted"
						action = "recovery"
					case 3:
						status = "failed"
						code = "stun_redirect_unsupported"
					}
					j := next.Jobs[i]
					j.Status, j.Code = status, code
					if i < 4 && i < wols {
						if status == "succeeded" {
							j.Code = "wol_socket_accepted"
						}
						if status == "failed" {
							j.Code = "wol_platform_unsupported"
						}
					} else if i < 4 && (choice == 0 || choice == 1) {
						j.STUN = &STUNObservation{Scope: "loopback-only", Server: "127.255.255.255:65535", Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: at, ElapsedMS: 9223372036854775807, Attempts: 3, Fingerprint: "absent"}
					}
					next.Jobs[i] = j
					auditAt := at
					if j.Operation == stunProbeOperation || action == "recovery" {
						auditAt = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("capacity", 14*60*60))
					}
					next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: status, At: auditAt, Service: j.Service})
				}
				if initial != 2 {
					v.Phase = "ready"
				}
				after, e := json.Marshal(next)
				if e != nil {
					t.Fatal(e)
				}
				delta := len(after) - len(before)
				if delta > maximum {
					maximum = delta
				}
				if delta > bound || delta > 16384 {
					t.Fatal("underestimated", wols, mix, initial, delta, bound)
				}
			}
		}
		// One actual maximum-sized admitted state per mixture, not a guessed length.
		s.Runtime = map[string]string{"padding": ""}
		raw, _ := json.Marshal(s)
		s.Runtime["padding"] = strings.Repeat("x", stateMaxBytes-stateRecoveryReserve-len(raw))
		raw, _ = json.Marshal(s)
		if len(raw) != 8372224 || len(raw)+maximum > 8388608 {
			t.Fatal("padded shared bound")
		}
		t.Logf("WOL=%d STUN=%d exhaustive terminal/recovery max=%d", wols, 4-wols, maximum)
	}
}

func TestFileInitializationCapacityBeforeGuardSave(t *testing.T) {
	g, p := fileInitializationGateway(t)
	plan := fileInitPreview(t, g, p)
	g.state.Runtime = map[string]string{"padding": ""}
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	g.state.Runtime["padding"] = strings.Repeat("x", stateMaxBytes-stateRecoveryReserve-len(raw))
	saves := 0
	g.writer = fileSaveFunc(func(diskState) error { saves++; return nil })
	beforeKeys := len(g.state.Keys)
	if _, e = g.ExecuteFileBrowserInitialization(p, plan.ID, fileInitKey()); e == nil || e.Error() != "storage_limit" {
		t.Fatal(e)
	}
	if saves != 0 || g.state.PrivateFiles != nil || len(g.state.Jobs) != 0 || len(g.state.Keys) != beforeKeys {
		t.Fatal("capacity rejected after admission")
	}
	if _, e = os.Lstat(fileInitRoot(g)); !os.IsNotExist(e) {
		t.Fatal("capacity created root")
	}
}
