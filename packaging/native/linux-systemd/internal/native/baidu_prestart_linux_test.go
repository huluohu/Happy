package native

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func baiduPrestartFixture() (baiduPrestartPolicy, baiduPrestartObservation) {
	p := baiduPrestartPolicy{Boot: [16]byte{1}, Invocation: [16]byte{2}, ManagerSHA: [32]byte{1},
		UnitSHA: [32]byte{2}, LauncherSHA: [32]byte{3}, ProductSHA: [32]byte{4},
		ProfileSHA: sha256.Sum256([]byte("owned readonly profile")), KeySHA: sha256.Sum256([]byte("owned mock key")),
		UID: 901, GID: 902, StartJob: 77, ReadOnlyApproved: true}
	o := baiduPrestartObservation{Boot: p.Boot, Invocation: p.Invocation,
		ManagerPID: 1, ManagerUID: 0, ManagerStarted: 43, ManagerSHA: p.ManagerSHA, ManagerConnection: ":1.4",
		ManagerAuthenticated: true, UnitSHA: p.UnitSHA, Unit: "happy.service", UnitForSelf: "happy.service",
		UnitType: "exec", ExecStartExact: true, Cgroup: "/system.slice/happy.service", KernelCgroup: "/system.slice/happy.service",
		UID: p.UID, GID: p.GID, SelfPID: 133, MainPID: 133, SelfStarted: 96, LauncherSHA: p.LauncherSHA,
		ProductSHA: p.ProductSHA, ProductDevice: 1, ProductInode: 7,
		Active: "activating", Sub: "start", JobType: "start", Job: p.StartJob,
		CredentialMount: 22, CredentialMountReadOnly: true,
		Profile: baiduPrestartFile{Device: 2, Inode: 3, Mount: 22, Size: 22, UID: 901, GID: 902, Links: 1, Regular: true, Mode: 0400},
		Key:     baiduPrestartFile{Device: 2, Inode: 4, Mount: 22, Size: 14, UID: 901, GID: 902, Links: 1, Regular: true, Mode: 0400}}
	return p, o
}

type baiduPrestartCountingRead struct {
	s     string
	label string
	log   *[]string
}

func (r baiduPrestartCountingRead) ReadAt(p []byte, off int64) (int, error) {
	*r.log = append(*r.log, r.label)
	return strings.NewReader(r.s).ReadAt(p, off)
}

func TestBaiduPrestartRejectsUntrustedEvidenceBeforeAnyRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*baiduPrestartObservation)
	}{
		{"untrusted bus", func(o *baiduPrestartObservation) { o.ManagerAuthenticated = false }},
		{"wrong root", func(o *baiduPrestartObservation) { o.ManagerUID = 12 }},
		{"not system manager", func(o *baiduPrestartObservation) { o.ManagerPID = 2 }},
		{"bad connection name", func(o *baiduPrestartObservation) { o.ManagerConnection = "org.freedesktop.systemd1" }},
		{"old boot", func(o *baiduPrestartObservation) { o.Boot[0]++ }},
		{"other invocation", func(o *baiduPrestartObservation) { o.Invocation[0]++ }},
		{"effective config changed", func(o *baiduPrestartObservation) { o.UnitSHA[0]++ }},
		{"foreign exec", func(o *baiduPrestartObservation) { o.ExecStartExact = false }},
		{"drop-in", func(o *baiduPrestartObservation) { o.HasOverrides = true }},
		{"transient unit", func(o *baiduPrestartObservation) { o.Transient = true }},
		{"other unit for process", func(o *baiduPrestartObservation) { o.UnitForSelf = "other.service" }},
		{"kernel cgroup drift", func(o *baiduPrestartObservation) { o.KernelCgroup += "/nested" }},
		{"not main", func(o *baiduPrestartObservation) { o.MainPID++ }},
		{"pending control job", func(o *baiduPrestartObservation) { o.ControlPID = 18 }},
		{"foreign start job", func(o *baiduPrestartObservation) { o.Job++ }},
		{"unknown phase", func(o *baiduPrestartObservation) { o.Sub = "start-pre" }},
		{"wrong actor", func(o *baiduPrestartObservation) { o.GID++ }},
		{"wrong launcher", func(o *baiduPrestartObservation) { o.LauncherSHA[0]++ }},
		{"wrong product", func(o *baiduPrestartObservation) { o.ProductSHA[0]++ }},
		{"writable mount", func(o *baiduPrestartObservation) { o.CredentialMountReadOnly = false }},
		{"foreign key mount", func(o *baiduPrestartObservation) { o.Key.Mount++ }},
		{"alias credential", func(o *baiduPrestartObservation) { o.Key.Inode = o.Profile.Inode }},
		{"hard-linked credential", func(o *baiduPrestartObservation) { o.Key.Links = 2 }},
		{"writable credential", func(o *baiduPrestartObservation) { o.Key.Mode = 0600 }},
		{"oversize profile", func(o *baiduPrestartObservation) { o.Profile.Size = 8193 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, o := baiduPrestartFixture()
			tc.mutate(&o)
			log := []string{}
			e := baiduPrestartExecutor{}
			err := e.run(t.Context(), p, func(context.Context) (baiduPrestartObservation, error) { return o, nil },
				baiduPrestartCountingRead{"owned readonly profile", "profile", &log}, baiduPrestartCountingRead{"owned mock key", "key", &log},
				func(context.Context, []byte, []byte) error { log = append(log, "launch"); return nil })
			if !errors.Is(err, errBaiduPrestartRefused) || len(log) != 0 {
				t.Fatalf("bad admission crossed custody boundary: %v %v", log, err)
			}
		})
	}
}

func TestBaiduPrestartSequenceAndOneShot(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want []string
		fail bool
	}{
		{"valid", []string{"observe", "profile", "observe", "key", "observe", "launch"}, false},
		{"profile drift", []string{"observe", "profile"}, true},
		{"lost manager", []string{"observe", "profile", "observe"}, true},
		{"key replaced", []string{"observe", "profile", "observe"}, true},
		{"key digest mismatch", []string{"observe", "profile", "observe", "key"}, true},
		{"changed late owner", []string{"observe", "profile", "observe", "key", "observe"}, true},
		{"regressed phase", []string{"observe", "profile", "observe", "key", "observe"}, true},
		{"launch failed", []string{"observe", "profile", "observe", "key", "observe", "launch"}, true},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			p, original := baiduPrestartFixture()
			log := []string{}
			reads := 0
			observe := func(context.Context) (baiduPrestartObservation, error) {
				log = append(log, "observe")
				reads++
				o := original
				if reads > 1 {
					o.Active = "active"
					o.Sub = "running"
					o.Job = 0
					o.JobType = ""
				}
				if reads == 2 && tc.kind == "lost manager" {
					return o, errors.New("untrusted fixture text")
				}
				if reads == 2 && tc.kind == "key replaced" {
					o.Key.Inode++
				}
				if reads == 3 && tc.kind == "changed late owner" {
					o.ManagerConnection = ":1.99"
				}
				if reads == 3 && tc.kind == "regressed phase" {
					o = original
				}
				return o, nil
			}
			var profile io.ReaderAt = baiduPrestartCountingRead{"owned readonly profile", "profile", &log}
			if tc.kind == "profile drift" {
				profile = baiduPrestartCountingRead{"alter readonly profile", "profile", &log}
			}
			var key io.ReaderAt = baiduPrestartCountingRead{"owned mock key", "key", &log}
			if tc.kind == "key digest mismatch" {
				key = baiduPrestartCountingRead{"other mock key", "key", &log}
			}
			var seenProfile, seenKey []byte
			launch := func(_ context.Context, a, b []byte) error {
				log = append(log, "launch")
				if string(a) != "owned readonly profile" || string(b) != "owned mock key" {
					t.Fatal("not the approved bytes")
				}
				seenProfile, seenKey = a, b
				if tc.kind == "launch failed" {
					return errors.New("no secret details")
				}
				return nil
			}
			e := baiduPrestartExecutor{}
			got := e.run(t.Context(), p, observe, profile, key, launch)
			if (got != nil) != tc.fail || !reflect.DeepEqual(log, tc.want) {
				t.Fatalf("events=%v want=%v error=%v", log, tc.want, got)
			}
			for _, secret := range [][]byte{seenProfile, seenKey} {
				for _, b := range secret {
					if b != 0 {
						t.Fatal("retained credential buffer")
					}
				}
			}
			if e.run(t.Context(), p, observe, profile, key, launch) == nil || !reflect.DeepEqual(log, tc.want) {
				t.Fatal("replayed a consumed executor")
			}
		})
	}
}
