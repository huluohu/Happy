package core

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestACMERecoveryStoreEnrollmentInterruptedStaysRequired(t *testing.T) {
	p, m, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	v.fault = func(at string) error {
		if at == "recovery.enrolled" {
			return errors.New("owned interruption after authenticated enrollment")
		}
		return nil
	}
	if s, e := v.EnableRecoveryStore(b, "installation-1"); e == nil || s != nil {
		t.Fatal("interrupted enable accepted")
	}
	v.Close()
	for _, n := range []string{"recovery.json", "recovery.journal"} {
		if _, e = os.Stat(filepath.Join(p, n)); !os.IsNotExist(e) {
			t.Fatal("unexpected initialized history", n, e)
		}
	}
	if x, e := OpenACMEVault(p, m, b); e == nil {
		x.Close()
		t.Fatal("enrollment marker lost after interruption")
	}
}
func TestACMERecoveryStoreFaultsFenceAndRestartReadonly(t *testing.T) {
	for _, stage := range []string{"recovery-pending", "recovery-object", "recovery-committed"} {
		for _, point := range []string{"created", "before-file-sync", "before-rename", "after-rename", "before-directory-sync", "after-directory-sync"} {
			t.Run(stage+"."+point, func(t *testing.T) {
				p, m, b := acmeVaultFixture(t)
				v, e := CreateACMEVault(p, m, b)
				if e != nil {
					t.Fatal(e)
				}
				s, e := v.EnableRecoveryStore(b, "installation-1")
				if e != nil {
					t.Fatal(e)
				}
				v.fault = func(at string) error {
					if at == stage+"."+point {
						return errors.New("owned CAS ACK fault")
					}
					return nil
				}
				if e = s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("next")); e == nil || e.Error() != "acme_recovery_unknown" {
					t.Fatal("unknown not preserved", e)
				}
				v.life.Lock()
				fenced := v.fenced
				v.life.Unlock()
				if !fenced {
					t.Fatal("only adapter fenced")
				}
				v.Close()
				before := map[string][]byte{}
				for _, name := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal"} {
					before[name], _ = os.ReadFile(filepath.Join(p, name))
				}
				x, e := OpenACMEVault(p, m, b)
				expected := stage == "recovery-pending" && (point == "created" || point == "before-file-sync" || point == "before-rename") || stage == "recovery-committed" && (point == "after-rename" || point == "before-directory-sync" || point == "after-directory-sync")
				if expected != (e == nil) {
					t.Fatal("wrong durable classification", e)
				}
				if e == nil {
					defer x.Close()
					reopened, e := x.RecoveryStore(b, "installation-1")
					if e != nil {
						t.Fatal(e)
					}
					if reopened.CompareAndSwap(context.Background(), "new", acmeVaultHash(nil), []byte("new")) == nil {
						t.Fatal("unknown restarted writable")
					}
				}
				for name, raw := range before {
					after, _ := os.ReadFile(filepath.Join(p, name))
					if !bytes.Equal(raw, after) {
						t.Fatal("Open rewrote history", name)
					}
				}
			})
		}
	}
}
func TestACMERecoveryStoreCASIsExclusiveAndKeyJournalIndependent(t *testing.T) {
	p, m, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.EnableRecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	before := map[string][]byte{}
	for _, n := range []string{"vault.json", "vault.journal"} {
		before[n], _ = os.ReadFile(filepath.Join(p, n))
	}
	start := make(chan struct{})
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			results <- s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("private-history-sentinel-not-in-cleartext"))
		}()
	}
	close(start)
	wins := 0
	for i := 0; i < 8; i++ {
		if <-results == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatal("CAS winners", wins)
	}
	if e = s.CompareAndSwap(context.Background(), "recovery:original:read-1", acmeVaultHash(nil), []byte("receipt")); e != nil {
		t.Fatal(e)
	}
	for n, raw := range before {
		after, _ := os.ReadFile(filepath.Join(p, n))
		if !bytes.Equal(raw, after) {
			t.Fatal("CAS changed key journal", n)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(p, "recovery.json"))
	if bytes.Contains(raw, []byte("private-history-sentinel-not-in-cleartext")) {
		t.Fatal("plaintext history exposed")
	}
}
func TestACMERecoveryStoreLateCustodyAndBinding(t *testing.T) {
	for _, mode := range []string{"chmod", "replace", "symlink", "journal-substitute", "owner", "epoch", "installation"} {
		t.Run(mode, func(t *testing.T) {
			p, m, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(p, m, b)
			if e != nil {
				t.Fatal(e)
			}
			defer v.Close()
			s, e := v.EnableRecoveryStore(b, "installation-1")
			if e != nil {
				t.Fatal(e)
			}
			if mode == "owner" || mode == "epoch" || mode == "installation" {
				bad := b
				name := "installation-1"
				if mode == "owner" {
					bad.Owner = "foreign"
				}
				if mode == "epoch" {
					bad.Epoch++
				}
				if mode == "installation" {
					name = "other"
				}
				if _, e = v.RecoveryStore(bad, name); e == nil {
					t.Fatal("foreign binding accepted")
				}
				return
			}
			v.fault = func(at string) error {
				if at != "recovery-object.after-rename" {
					return nil
				}
				target := filepath.Join(p, "recovery.json")
				switch mode {
				case "chmod":
					return os.Chmod(target, 0644)
				case "replace":
					raw, e := os.ReadFile(target)
					if e != nil {
						return e
					}
					if e = os.Rename(target, target+"-original"); e != nil {
						return e
					}
					return os.WriteFile(target, raw, 0600)
				case "symlink":
					if e = os.Rename(target, target+"-original"); e != nil {
						return e
					}
					return os.Symlink(target+"-original", target)
				case "journal-substitute":
					raw, e := os.ReadFile(filepath.Join(p, "vault.journal"))
					if e != nil {
						return e
					}
					return os.WriteFile(filepath.Join(p, "recovery.journal"), raw, 0600)
				}
				return nil
			}
			if e = s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("next")); e == nil {
				t.Fatal("late custody accepted")
			}
		})
	}
}
func TestACMERecoveryStoreCloseRevokeJoinsCAS(t *testing.T) {
	for _, mode := range []string{"close", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			p, m, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(p, m, b)
			if e != nil {
				t.Fatal(e)
			}
			s, e := v.EnableRecoveryStore(b, "installation-1")
			if e != nil {
				t.Fatal(e)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer func() { unblock(); v.Close() }()
			v.fault = func(at string) error {
				if at == "recovery-object.before-file-sync" {
					close(entered)
					<-release
				}
				return nil
			}
			done := make(chan error, 1)
			go func() { done <- s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("next")) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("CAS barrier missed")
			}
			closed := make(chan error, 1)
			go func() {
				if mode == "revoke" {
					closed <- v.Revoke()
				} else {
					v.Close()
					closed <- nil
				}
			}()
			deadline := time.After(3 * time.Second)
			for {
				v.life.Lock()
				stopped := v.closed
				v.life.Unlock()
				if stopped {
					break
				}
				select {
				case <-deadline:
					t.Fatal("close did not stop admission")
				default:
					runtime.Gosched()
				}
			}
			select {
			case <-closed:
				t.Fatal("close returned before CAS joined")
			default:
			}
			unblock()
			if e = <-done; e == nil {
				t.Fatal("late CAS success after close")
			}
			if e = <-closed; e != nil {
				t.Fatal("close/revoke", e)
			}
			if _, e = s.Load(context.Background(), "original"); e == nil {
				t.Fatal("closed load")
			}
			x, e := OpenACMEVault(p, m, b)
			if mode == "revoke" && e == nil {
				x.Close()
				t.Fatal("durable revoke reopened")
			}
			if e == nil {
				x.Close()
			}
		})
	}
}
func TestACMERecoveryStoreActualProcessLockAndReopen(t *testing.T) {
	if mode := os.Getenv("HAPPY_TEST_RECOVERY_STORE_CHILD"); mode != "" {
		p, m := os.Getenv("HAPPY_TEST_RECOVERY_STORE_PATH"), os.Getenv("HAPPY_TEST_RECOVERY_STORE_MASTER")
		b := ACMEVaultBinding{Owner: "owned-operator", Epoch: 1}
		v, e := OpenACMEVault(p, m, b)
		if mode == "locked" {
			if e == nil {
				v.Close()
				t.Fatal("other process lock bypassed")
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		defer v.Close()
		s, e := v.RecoveryStore(b, "installation-1")
		if e != nil {
			t.Fatal(e)
		}
		raw, e := s.Load(context.Background(), "original")
		if e != nil || string(raw) != "persisted" {
			t.Fatal("child read", e)
		}
		if s.CompareAndSwap(context.Background(), "child", acmeVaultHash(nil), []byte("bad")) == nil {
			t.Fatal("child restart unlocked")
		}
		return
	}
	p, m, b := acmeVaultFixture(t)
	if b.Owner != "owned-operator" || b.Epoch != 1 {
		t.Fatal("fixture binding assumption changed")
	}
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.EnableRecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("persisted")); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"locked", "reopen"} {
		if mode == "reopen" {
			v.Close()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestACMERecoveryStoreActualProcessLockAndReopen$", "-test.count=1")
		cmd.Env = append(os.Environ(), "HAPPY_TEST_RECOVERY_STORE_CHILD="+mode, "HAPPY_TEST_RECOVERY_STORE_PATH="+p, "HAPPY_TEST_RECOVERY_STORE_MASTER="+m)
		out, e := cmd.CombinedOutput()
		cancel()
		if e != nil {
			t.Fatalf("child %s %v %s", mode, e, out)
		}
	}
}
