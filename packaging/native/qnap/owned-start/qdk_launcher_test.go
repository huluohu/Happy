//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type qdkOperatorReplies struct {
	bytes.Buffer
	observe func(string)
}

func (out *qdkOperatorReplies) WriteString(reply string) (int, error) {
	if out.observe != nil {
		out.observe(reply)
	}
	return out.Buffer.WriteString(reply)
}

func TestQDKActorLauncherSessionAndDisconnect(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("real nonroot guarded Linux child required")
	}
	for _, tc := range []struct {
		name, in, out string
		clean         bool
	}{
		{"normal", "start\nstatus\nstop\nstatus\nquit\n", "ready\n0\n0\n0\n3\n", true},
		{"first start material refused then restored", "start\nstatus\nstart\nstatus\nstop\nstatus\nquit\n", "ready\n1\n3\n0\n0\n0\n3\n", true},
		{"first start dispatched failure", "start\nstatus\nquit\n", "ready\n1\n", false},
		{"first start changed worker", "start\nstatus\nstop\nstatus\nquit\n", "ready\n1\n0\n0\n3\n", true},
		{"running backup refused", "start\nbackup-begin\nstatus\nstop\nstatus\nquit\n", "ready\n0\nbackup-refused\n0\n0\n3\n", true},
		{"invalid backup review", "start\nstop\nbackup-begin\nstatus\nquit\n", "ready\n0\n0\nbackup-refused\n3\n", true},
		{"duplicate start", "start\nstart\nstatus\nstop\nstatus\nquit\n", "ready\n0\n1\n0\n0\n3\n", true},
		{"restart preflight denied", "start\nrestart\nstatus\nstop\nstatus\nquit\n", "ready\n0\n1\n0\n0\n3\n", true},
		{"restart preflight allowed", "start\nrestart\nstatus\nstop\nstatus\nquit\n", "ready\n0\n0\n0\n0\n3\n", true},
		{"restart dispatched failure", "start\nrestart\nstatus\nquit\n", "ready\n0\n1\n", false},
		{"unknown before start", "start\n", "ready\n1\n", false},
		{"maintenance", "start\ncheck-owner\nstatus\nquiesce\nstatus\nquiesce\nquit\n", "ready\n0\n1\n0\n0\n3\n0\n", true},
		{"refused inspection", "start\nquiesce\ncheck-owner\nstatus\nquit\n", "ready\n0\n0\n1\n3\n", true},
		{"disconnect", "start\nstatus\n", "ready\n0\n0\n", false},
		{"running quit", "start\nquit\n", "ready\n0\n", false},
		{"partial", "sta", "ready\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := t.TempDir()
			if err := os.Mkdir(filepath.Join(pkg, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			script, err := os.ReadFile("../Happy.sh")
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(pkg, "Happy-local-actor.sh"), script, 0755); err != nil {
				t.Fatal(err)
			}
			testExe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			helper := "#!/bin/sh\nexport HAPPY_QDK_BRIDGE_FIXTURE=yes\nexec \"" + testExe + "\" -test.run='^TestQDKFixtureBridgeClient$' -- \"$@\"\n"
			callbacks := filepath.Join(pkg, "callbacks")
			if strings.HasPrefix(tc.name, "first start") || tc.name == "restart preflight denied" || tc.name == "restart preflight allowed" {
				helper = strings.Replace(helper, "#!/bin/sh\n",
					"#!/bin/sh\nprintf '%s\\n' \"$7\" >> '"+callbacks+"'\n", 1)
			}
			if tc.name == "unknown before start" {
				helper = strings.Replace(helper, "#!/bin/sh\n", "#!/bin/sh\n[ \"$7\" != status ] || exit 1\n", 1)
			}
			if err = os.WriteFile(filepath.Join(pkg, "bin", "happy-qnap-owned-start"), []byte(helper), 0755); err != nil {
				t.Fatal(err)
			}
			pins := filepath.Join(pkg, "pins")
			if err := os.Mkdir(pins, 0700); err != nil {
				t.Fatal(err)
			}
			actor, reviewFile := filepath.Join(pins, "actor.json"), filepath.Join(pins, "review.json")
			p := plan{Format: reviewFormat, Identity: review{UID: uid, GID: gid}}
			p.Identity.Roots[0].Path = pkg
			reviewPin := actorFixture(t, reviewFile, p)
			actorPin := actorFixture(t, actor, approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin})
			approved := []string{actor, actorPin, reviewFile, reviewPin}
			w := retainedQNAPWorker{knownStopped: tc.name != "unknown before start", authorize: func() error { return checkSupervisorActor(approved, p) }}
			var output qdkOperatorReplies
			var child, previous *exec.Cmd
			var data, slot *os.File
			var slotIdentity os.FileInfo
			var verifySlot func()
			if tc.name == "first start material refused then restored" || tc.name == "first start dispatched failure" {
				app := t.TempDir()
				data, err = openDir(app)
				if err != nil {
					t.Fatal(err)
				}
				defer data.Close()
				slot, err = claimSupervisorSlot(data)
				if err != nil {
					t.Fatal(err)
				}
				defer slot.Close()
				slotIdentity, err = slot.Stat()
				if err != nil {
					t.Fatal(err)
				}
				verifySlot = func() {
					current, err := os.Lstat(filepath.Join(app, localSlotName))
					if err != nil || !os.SameFile(slotIdentity, current) {
						t.Fatalf("owned live session's slot was discarded/replaced: %v", err)
					}
				}
			}
			approvedMaterial := filepath.Join(pkg, "original-approved-material")
			checkMaterial := func() error {
				raw, err := os.ReadFile(approvedMaterial)
				if err != nil || string(raw) != "original approved fixture bytes" {
					return errors.New("original approved startup material is not present")
				}
				return nil
			}
			if tc.name == "first start material refused then restored" {
				var restored bool
				output.observe = func(row string) {
					if row == "3\n" && !restored {
						verifySlot()
						// The operator observes the same stopped session,
						// restores the original approved bytes, then explicitly
						// issues their separate second start command.
						if err := os.WriteFile(approvedMaterial, []byte("original approved fixture bytes"), 0600); err != nil {
							t.Fatal(err)
						}
						restored = true
					}
				}
			}
			input, caller, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			if _, err := caller.WriteString(tc.in); err != nil {
				t.Fatal(err)
			}
			if err := caller.Close(); err != nil {
				t.Fatal(err)
			}
			err = launchQDKActorSession(approved, pkg, input, &output, &w, func() (*exec.Cmd, func(), error) {
				if tc.name == "first start material refused then restored" {
					if err := checkMaterial(); err != nil {
						return nil, nil, err
					}
				}
				if tc.name == "first start dispatched failure" {
					return nil, nil, errors.New("worker start boundary failed after dispatch")
				}
				if child != nil {
					if tc.name == "restart preflight denied" || tc.name == "restart dispatched failure" {
						return nil, nil, errors.New("replacement preparation not qualified")
					}
					if tc.name != "restart preflight allowed" || previous != nil || child.ProcessState == nil {
						t.Error("unexpected second child preparation or original worker not reaped")
					}
					previous = child
				}
				child = exec.Command("/bin/sleep", "15")
				return child, func() {}, nil
			}, func() error {
				state, err := w.status()
				if state == qnapWorkerStopped && err == nil {
					switch tc.name {
					case "first start material refused then restored":
						return checkMaterial()
					case "first start changed worker":
						// Simulate a different observation across preflight,
						// using an actual retained process owned by this test.
						child = exec.Command("/bin/sleep", "15")
						return w.start(child)
					}
					return nil
				}
				if tc.name == "restart preflight denied" {
					return errors.New("replacement preparation not qualified")
				}
				if (tc.name != "restart preflight allowed" && tc.name != "restart dispatched failure") ||
					child == nil || child.Process == nil || err != nil || state != qnapWorkerRunning {
					t.Error("unexpected restart preflight or original worker not still running")
				}
				return nil
			})
			if (err == nil) != tc.clean || output.String() != tc.out {
				t.Fatalf("session clean=%t output=%q err=%v", tc.clean, output.String(), err)
			}
			if verifySlot != nil {
				verifySlot()
				if tc.clean {
					if err := releaseSupervisorSlot(data, slot, &w); err != nil {
						t.Fatal(err)
					}
					if _, err := os.Lstat(filepath.Join(data.Name(), localSlotName)); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("confirmed explicit stop and quit did not release its own slot")
					}
				}
			}
			noStart := tc.name == "partial" || tc.name == "unknown before start" || tc.name == "first start dispatched failure"
			if !noStart && (child == nil || child.ProcessState == nil) {
				t.Fatal("actual retained child not reaped")
			}
			if noStart && child != nil {
				t.Fatal("unconfirmed operation started child")
			}
			if tc.name == "restart preflight allowed" &&
				(previous == nil || previous.ProcessState == nil || previous.Process.Pid == child.Process.Pid) {
				t.Fatal("did not restart exactly the original retained worker")
			}
			want := map[string]string{
				"first start material refused then restored": "status\nstart\nstatus\nstop\nstatus\n",
				"first start dispatched failure":             "start\n",
				"first start changed worker":                 "status\nstop\nstatus\n",
				"restart preflight denied":                   "start\nstatus\nstop\nstatus\n",
				"restart preflight allowed":                  "start\nrestart\nstatus\nstop\nstatus\n",
			}[tc.name]
			if want != "" {
				trace, err := os.ReadFile(callbacks)
				if err != nil || string(trace) != want {
					t.Fatalf("unexpected executable lifecycle callbacks: %q %v", trace, err)
				}
			}
		})
	}
}

func TestQDKRestartRequiresTheSameRetainedChildAcrossPreflight(t *testing.T) {
	if liveCustody(os.Geteuid(), os.Getegid()) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("real nonroot guarded Linux child required")
	}
	ctx := context.Background()
	w := retainedQNAPWorker{knownStopped: true, authorize: func() error { return nil }}
	first, next := exec.Command("/bin/sleep", "15"), exec.Command("/bin/sleep", "15")
	if err := w.start(first); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		w.authorize = func() error { return nil }
		_ = w.stop(ctx)
	})
	if !qdkRestartReady(&w, func() error { return nil }) {
		t.Fatal("unchanged retained running child refused")
	}
	if qdkRestartReady(&w, func() error {
		if err := w.stop(ctx); err != nil {
			t.Fatal(err)
		}
		if err := w.start(next); err != nil {
			t.Fatal(err)
		}
		return nil
	}) {
		t.Fatal("replacement PIDFD accepted on identical running status")
	}
	if status, err := w.status(); err != nil || status != qnapWorkerRunning ||
		first.ProcessState == nil || next.Process == nil || next.Process.Pid == first.Process.Pid {
		t.Fatalf("unexpected replacement fixture state: %v %v", status, err)
	}
	if qdkRestartReady(&w, func() error {
		w.authorize = func() error { return errors.New("actor no longer approved") }
		return nil
	}) {
		t.Fatal("lost actor authorization accepted after preflight")
	}
	w.authorize = func() error { return nil }
}

func TestQDKRestartChecksUseOnlyPinnedProgramAndFixedLocalInputs(t *testing.T) {
	root := t.TempDir()
	app, media := filepath.Join(root, "app"), filepath.Join(root, "files")
	for _, path := range []string{app, media} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var p plan
	p.Identity.Roots[1].Path, p.Identity.Roots[2].Path = app, media
	// The helper may not supply arbitrary flags, paths, commands or output.
	program := filepath.Join(root, "synthetic-pinned-program")
	script := "#!/bin/sh\n" +
		"[ \"$#\" = 5 ] && [ \"$2\" = --data ] && [ \"$3\" = " + app + " ] || exit 90\n" +
		"case \"$1\" in\n" +
		"management-tls-check) [ \"$4\" = --listen ] && [ \"$5\" = 127.0.0.1:16666 ] && [ -f \"$3/tls-ok\" ] ;;\n" +
		"folders-enrollment-root-check) [ \"$4\" = --media-root ] && [ \"$5\" = " + media +
		" ] && [ -f \"$3/media-ok\" ] ;;\n" +
		"*) exit 91 ;;\nesac\n"
	if err := os.WriteFile(program, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	pinned, err := os.Open(program)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	if err := os.Rename(program, program+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, []byte("#!/bin/sh\nexit 99\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := checkQDKRestartInputs(p, pinned); err == nil {
		t.Fatal("missing TLS proof accepted")
	}
	if err := os.WriteFile(filepath.Join(app, "tls-ok"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkQDKRestartInputs(p, pinned); err == nil {
		t.Fatal("missing exact media proof accepted")
	}
	if err := os.WriteFile(filepath.Join(app, "media-ok"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkQDKRestartInputs(p, pinned); err != nil {
		t.Fatal(err)
	}
	p.Identity.Roots[2].Path = filepath.Join(root, "different")
	if err := checkQDKRestartInputs(p, pinned); err == nil {
		t.Fatal("different media path accepted")
	}
}

func TestQDKLauncherMaintenance(t *testing.T) {
	if qdkAction("backup-begin") || qdkAction("backup-end") || qdkAction("quiesce") || qdkAction("check-owner") {
		t.Fatal("compound actions must not be accepted on the control wire")
	}
	for _, tc := range []struct {
		action, receipt, trace string
		results                []int
		failed                 bool
		want                   int
	}{
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 3}, false, 0},
		{"check-owner", ownerPreconditionReceipt, "status", []int{0}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status", []int{1}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 0}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 1}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect", []int{3}, true, 1},
		{"check-owner", ownerPreconditionReceipt + "\n", "status inspect", []int{3}, false, 1},
		{"check-owner", "", "status inspect", []int{3}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 3}, false, 0},
		{"quiesce", "", "status status", []int{3, 3}, false, 0},
		{"quiesce", "", "status", []int{1}, false, 1},
		{"quiesce", "", "status stop", []int{0, 1}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 0}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 1}, false, 1},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var calls []string
			next := 0
			call := func(action string) int {
				calls = append(calls, action)
				if next >= len(tc.results) {
					t.Fatal("unexpected retry")
				}
				next++
				return tc.results[next-1]
			}
			inspect := func(out io.Writer) error {
				calls = append(calls, "inspect")
				_, err := io.WriteString(out, tc.receipt)
				if tc.failed {
					return errors.New("refused")
				}
				return err
			}
			got := qdkLauncherMaintenance(tc.action, call, inspect)
			trace := strings.Join(calls, " ")
			if got != tc.want || trace != tc.trace || next != len(tc.results) {
				t.Fatalf("result=%d trace=%q want %d %q", got, trace, tc.want, tc.trace)
			}
		})
	}
}
