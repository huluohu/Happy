//go:build linux || darwin

package cloudstorage

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestBaiduTimedClosureProbeRequiresStableDefiniteAbsence(t *testing.T) {
	for _, tt := range []struct {
		name  string
		proof []bool
		stats []error
		want  baiduTimedClosureState
	}{
		{"double ENOENT", []bool{true, true, true, true}, []error{syscall.ENOENT, syscall.ENOENT}, baiduTimedClosureAbsent},
		{"changed custody after ENOENT", []bool{true, false}, []error{syscall.ENOENT}, baiduTimedClosureUnknown},
		{"I/O instead of absence", []bool{true, true}, []error{syscall.EIO}, baiduTimedClosureUnknown},
		{"second read unavailable", []bool{true, true, true, true}, []error{syscall.ENOENT, syscall.EACCES}, baiduTimedClosureUnknown},
		{"observed existing on recheck", []bool{true, true, true, true}, []error{syscall.ENOENT, nil}, baiduTimedClosurePresent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			index, scan := 0, 0
			got := probeBaiduTimedClosure(func() bool {
				if index >= len(tt.proof) {
					t.Fatal("unexpected extra custody read")
				}
				allowed := tt.proof[index]
				index++
				return allowed
			}, func() error {
				if scan >= len(tt.stats) {
					t.Fatal("unexpected extra metadata read")
				}
				err := tt.stats[scan]
				scan++
				return err
			})
			if got != tt.want {
				t.Fatalf("got %v want %v", got, tt.want)
			}
		})
	}
}

func TestBaiduTimedReceiptRejectsMalformedOrUnavailableClose(t *testing.T) {
	t.Run("original-mount", func(t *testing.T) { exerciseBaiduTimedClosure(t, false) })
	t.Run("original-host-journal", func(t *testing.T) { exerciseBaiduTimedClosure(t, true) })
}

func exerciseBaiduTimedClosure(t *testing.T, host bool) {
	for _, mode := range []string{"absent", "malformed", "unsafe mode", "closed descriptor", "settled"} {
		t.Run(mode, func(t *testing.T) {
			base, e := filepath.EvalSymlinks(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			dir := filepath.Join(base, "journal")
			if e = os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			identity := strings.Repeat("a", 64)
			if e = os.WriteFile(filepath.Join(dir, baiduFenceMarker), []byte(identity+"\n"), 0600); e != nil {
				t.Fatal(e)
			}
			fingerprint, e := BaiduUploadJournalFingerprint(dir)
			if e != nil {
				t.Fatal(e)
			}
			f, e := openBaiduUploadFence(dir, identity, fingerprint)
			if e != nil {
				t.Fatal(e)
			}
			physical := f.(*pinnedBaiduFence)
			defer physical.root.Close()
			const app, folder = "owned-app", "/approved"
			var j baiduTimedHistoryFence = physical
			if host {
				client := ownedBaiduJournalTransport(t, physical, app, folder)
				j, f = client, client
			}
			file := BaiduFileDigest{Name: "owned.txt", SHA256: strings.Repeat("b", 64), Size: 10}
			origin := [32]byte{1}
			if e = f.reserveBaidu(app, folder, file.Name, file.SHA256, file.Size); e != nil ||
				!recordBaiduTimedAttempt(j, app, folder, file, origin) {
				t.Fatal("original pinned journal", e)
			}
			key, _, ok := j.historySlot(app, folder, file)
			if !ok {
				t.Fatal("missing original reservation")
			}
			closeName := key + ".timed-settled"
			switch mode {
			case "malformed", "unsafe mode":
				perm := os.FileMode(0600)
				if mode == "unsafe mode" {
					perm = 0644
				}
				path := filepath.Join(dir, closeName)
				if e = os.WriteFile(path, []byte("incomplete"), perm); e != nil {
					t.Fatal(e)
				}
				if e = os.Chmod(path, perm); e != nil {
					t.Fatal(e)
				}
				if settleBaiduTimedAttempt(j, app, folder, file, origin) ||
					!f.priorExactBaidu(app, folder, file.Name, file.SHA256, file.Size) {
					t.Fatal("failed close reported success or released original exclusive fence")
				}
			case "closed descriptor":
				if e = physical.root.Close(); e != nil {
					t.Fatal(e)
				}
				if got := j.timedClosureState(closeName); got != baiduTimedClosureUnknown {
					t.Fatal("unavailable pinned root reported absent", got)
				}
			case "settled":
				if !settleBaiduTimedAttempt(j, app, folder, file, origin) {
					t.Fatal("could not record real close")
				}
			}
			want := mode == "absent"
			if got := baiduTimedAttemptOpen(j, app, folder, file, origin); got != want {
				t.Fatalf("got %v want %v", got, want)
			}
		})
	}
}
