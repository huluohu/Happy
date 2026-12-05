package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativePrepareInput(t *testing.T) (string, string) {
	t.Helper()
	path, master, b := acmeVaultFixture(t)
	b.Owner = strings.Repeat("a", 64)
	cert, _, _ := dockerTLSFixture(t)
	input := map[string]any{"version": 1, "vault": path, "master": master, "installation": "native-install", "issuer": "native-issuer", "account": "native-account", "sourceService": "challenge-source", "identityEpoch": strings.Repeat("b", 64), "binding": b, "directoryURL": "https://issuer.test:18443/directory", "address": "127.0.0.1:18443", "termsURL": "https://issuer.test:18443/terms", "transportCertificates": [][]byte{cert.Certificate[1]}, "issuerCertificates": [][]byte{cert.Certificate[1]}}
	raw, _ := json.Marshal(input)
	var canonical any
	if e := json.Unmarshal(raw, &canonical); e != nil {
		t.Fatal(e)
	}
	raw, _ = json.Marshal(canonical)
	file := filepath.Join(filepath.Dir(path), "prepare.json")
	if e := os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return file, path
}
func TestACMENativePrepareCancelDoesNotCreateVault(t *testing.T) {
	input, path := nativePrepareInput(t)
	_, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return false })
	if e == nil {
		t.Fatal("cancel accepted")
	}
	if _, e = os.Stat(filepath.Join(path, "vault.json")); !os.IsNotExist(e) {
		t.Fatalf("cancel wrote vault: %v", e)
	}
}
func TestACMENativePrepareActualReopenIsKeyOnly(t *testing.T) {
	input, path := nativePrepareInput(t)
	result, e := PrepareACMEKeyOnly(context.Background(), input, func(p ACMENativePreparePlan) bool { return p.ID != "" && p.ConfigHash != "" })
	if e != nil {
		t.Fatal(e)
	}
	if result.State != "key-only" {
		t.Fatal(result)
	}
	h, e := OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	if h.vault.header.RecoveryInstallation != "" || h.vault.recoveryActive {
		t.Fatal("enrolled during preparation")
	}
	if _, e = os.Stat(filepath.Join(path, "recovery.json")); !os.IsNotExist(e) {
		t.Fatalf("recovery state exists: %v", e)
	}
	if _, e = h.vault.DescribeRefs(context.Background(), h.input.Binding, h.input.ID, h.input.Account, h.input.Leaves); e != nil {
		t.Fatal(e)
	}
}
func TestACMENativePrepareRejectsChangedInputAfterConfirmation(t *testing.T) {
	input, path := nativePrepareInput(t)
	_, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool {
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		raw = []byte(strings.Replace(string(raw), "native-install", "other-install", 1))
		if err = os.WriteFile(input, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if e == nil {
		t.Fatal("changed confirmed input accepted")
	}
	if _, e = os.Stat(filepath.Join(path, "vault.json")); !os.IsNotExist(e) {
		t.Fatal("wrote after input changed", e)
	}
}
func TestACMENativePrepareRejectsSameBytesInputReplacement(t *testing.T) {
	input, path := nativePrepareInput(t)
	_, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool {
		raw, err := os.ReadFile(input)
		if err != nil {
			t.Fatal(err)
		}
		replacement := input + ".replacement"
		if err = os.WriteFile(replacement, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(replacement, input); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if e == nil {
		t.Fatal("same-byte replacement accepted")
	}
	if _, e = os.Stat(filepath.Join(path, "vault.json")); !os.IsNotExist(e) {
		t.Fatal("wrote after input replaced", e)
	}
}
func TestACMENativePrepareCustodyChangeCannotWriteLock(t *testing.T) {
	for _, which := range []string{"root", "master"} {
		t.Run(which, func(t *testing.T) {
			input, path := nativePrepareInput(t)
			called := false
			_, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool {
				called = true
				if which == "root" {
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				} else {
					raw, err := os.ReadFile(input)
					if err != nil {
						t.Fatal(err)
					}
					var c map[string]any
					if err = json.Unmarshal(raw, &c); err != nil {
						t.Fatal(err)
					}
					master := c["master"].(string)
					raw, err = os.ReadFile(master)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(master+".replacement", raw, 0600); err != nil {
						t.Fatal(err)
					}
					if err = os.Rename(master+".replacement", master); err != nil {
						t.Fatal(err)
					}
				}
				return true
			})
			if !called {
				t.Fatal("did not reach confirmation")
			}
			if e == nil {
				t.Fatal("changed custody accepted")
			}
			for _, name := range []string{"vault.lock", "vault.json", acmeNativeReceiptName} {
				if _, e = os.Stat(filepath.Join(path, name)); !os.IsNotExist(e) {
					t.Fatalf("wrote %s after custody changed: %v", name, e)
				}
			}
		})
	}
}
func TestACMENativePrepareRejectsNestedDuplicateBinding(t *testing.T) {
	input, path := nativePrepareInput(t)
	raw, e := os.ReadFile(input)
	if e != nil {
		t.Fatal(e)
	}
	raw = []byte(strings.Replace(string(raw), `"epoch":1`, `"epoch":1,"epoch":1`, 1))
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	called := false
	_, e = PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { called = true; return true })
	if e == nil || called {
		t.Fatal("duplicate nested binding reached confirmation/write")
	}
	if _, e = os.Stat(filepath.Join(path, "vault.json")); !os.IsNotExist(e) {
		t.Fatal("malformed input wrote", e)
	}
}
func TestACMENativePrepareExistingReceiptAndEnrolledStayClosed(t *testing.T) {
	input, path := nativePrepareInput(t)
	if _, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(filepath.Join(path, acmeNativeReceiptName))
	if e != nil {
		t.Fatal(e)
	}
	called := false
	if _, e = PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { called = true; return true }); e == nil || called {
		t.Fatal("existing material prepared again")
	}
	after, e := os.ReadFile(filepath.Join(path, acmeNativeReceiptName))
	if e != nil || string(before) != string(after) {
		t.Fatal("receipt overwritten", e)
	}
	h, e := OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h.vault.EnableRecoveryStore(h.input.Binding, h.input.ID); e != nil {
		t.Fatal(e)
	}
	h.Close()
	if reopened, e := OpenACMENativePrepared(context.Background(), input); e == nil {
		reopened.Close()
		t.Fatal("enrolled reopened as fresh")
	}
	v, e := OpenACMEVault(path, h.vault.masterPath, h.input.Binding)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	if _, e = v.Stage(h.input.Binding, "leaf"); e == nil || e.Error() != "acme_recovery_restart_locked" {
		t.Fatal("enrolled write unlocked", e)
	}
}
func TestACMENativePrepareLateReceiptMustNotCreateVault(t *testing.T) {
	input, path := nativePrepareInput(t)
	called := false
	_, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool {
		called = true
		if err := os.WriteFile(filepath.Join(path, acmeNativeReceiptName), []byte("existing"), 0600); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if !called || e == nil {
		t.Fatal("late receipt not rejected", e)
	}
	for _, n := range []string{"vault.lock", "vault.json"} {
		if _, e = os.Stat(filepath.Join(path, n)); !os.IsNotExist(e) {
			t.Fatalf("late receipt caused write %s: %v", n, e)
		}
	}
	raw, e := os.ReadFile(filepath.Join(path, acmeNativeReceiptName))
	if e != nil || string(raw) != "existing" {
		t.Fatal("overwrote receipt", e)
	}
}
func TestACMENativePrepareInputBoundaryNeverConfirms(t *testing.T) {
	for _, kind := range []string{"unknown", "null", "mode", "symlink", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			input, path := nativePrepareInput(t)
			raw, e := os.ReadFile(input)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "unknown":
				var obj map[string]any
				_ = json.Unmarshal(raw, &obj)
				obj["unexpected"] = true
				raw, _ = json.Marshal(obj)
				e = os.WriteFile(input, raw, 0600)
			case "null":
				raw = []byte(strings.Replace(string(raw), `"version":1`, `"version":null`, 1))
				e = os.WriteFile(input, raw, 0600)
			case "mode":
				e = os.Chmod(input, 0644)
			case "symlink":
				e = os.Rename(input, input+".actual")
				if e == nil {
					e = os.Symlink(input+".actual", input)
				}
			case "cancelled":
				cancel()
			}
			if e != nil {
				t.Fatal(e)
			}
			called := false
			_, e = PrepareACMEKeyOnly(ctx, input, func(ACMENativePreparePlan) bool { called = true; return true })
			if e == nil || called {
				t.Fatal("unsafe input reached confirmation")
			}
			if _, e = os.Stat(filepath.Join(path, "vault.json")); !os.IsNotExist(e) {
				t.Fatal("unsafe input wrote", e)
			}
		})
	}
}
func TestACMENativePrepareTamperedReceiptCannotLoad(t *testing.T) {
	input, path := nativePrepareInput(t)
	if _, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	receipt := filepath.Join(path, acmeNativeReceiptName)
	raw, e := os.ReadFile(receipt)
	if e != nil {
		t.Fatal(e)
	}
	var r acmeNativeReceipt
	if e = json.Unmarshal(raw, &r); e != nil {
		t.Fatal(e)
	}
	r.Input.Account.SPKI = strings.Repeat("f", 64)
	raw, _ = json.Marshal(r)
	if e = os.WriteFile(receipt, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if h, e := OpenACMENativePrepared(context.Background(), input); e == nil {
		h.Close()
		t.Fatal("tampered key ref loaded")
	}
}
