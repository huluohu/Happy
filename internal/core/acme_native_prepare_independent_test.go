package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestIndependentNativeConfirmationAndMasterBinding(t *testing.T) {
	for _, mode := range []string{"nil-confirm", "cancel-during-confirm", "same-inode-master"} {
		t.Run(mode, func(t *testing.T) {
			input, path := nativePrepareInput(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var confirm func(ACMENativePreparePlan) bool
			if mode != "nil-confirm" {
				confirm = func(ACMENativePreparePlan) bool {
					if mode == "cancel-during-confirm" {
						cancel()
						return true
					}
					raw, e := os.ReadFile(input)
					if e != nil {
						t.Fatal(e)
					}
					var c acmeNativeConfig
					if e = json.Unmarshal(raw, &c); e != nil {
						t.Fatal(e)
					}
					before, e := os.Stat(c.Master)
					if e != nil {
						t.Fatal(e)
					}
					changed := fmt.Sprintf(`{"version":1,"key":"%s"}`, base64.RawStdEncoding.EncodeToString(make([]byte, 32)))
					if e = os.WriteFile(c.Master, []byte(changed), 0600); e != nil {
						t.Fatal(e)
					}
					after, e := os.Stat(c.Master)
					if e != nil || !os.SameFile(before, after) {
						t.Fatal("did not retain inode", e)
					}
					return true
				}
			}
			if _, e := PrepareACMEKeyOnly(ctx, input, confirm); e == nil {
				t.Fatal("unexpected preparation success")
			}
			entries, e := os.ReadDir(path)
			if e != nil || len(entries) != 0 {
				t.Fatalf("prewrite rejection left files: %v %v", entries, e)
			}
		})
	}
}
func TestIndependentNativeOpaqueOutput(t *testing.T) {
	input, _ := nativePrepareInput(t)
	if _, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	h, e := OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	for _, formatted := range []string{fmt.Sprintf("%v", h), fmt.Sprintf("%+v", h), fmt.Sprintf("%#v", h)} {
		if formatted != "[uninstalled native ACME material]" {
			t.Fatal("nonopaque formatter")
		}
	}
	raw, e := json.Marshal(h)
	if e != nil || string(raw) != `"[uninstalled native ACME material]"` {
		t.Fatal("nonopaque JSON", e)
	}
	typ := reflect.TypeOf(h)
	for _, name := range []string{"Stage", "Lease", "Sign", "Vault", "EnableRecoveryStore"} {
		if _, ok := typ.MethodByName(name); ok {
			t.Fatal("exposed native authority", name)
		}
	}
}
func TestIndependentNativeReceiptPurposeSubstitution(t *testing.T) {
	input, path := nativePrepareInput(t)
	if _, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(path, acmeNativeReceiptName)
	raw, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	var r acmeNativeReceipt
	if e = json.Unmarshal(raw, &r); e != nil {
		t.Fatal(e)
	}
	r.Input.Account, r.Input.Leaves[0] = r.Input.Leaves[0], r.Input.Account
	raw, e = json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if h, e := OpenACMENativePrepared(context.Background(), input); e == nil {
		h.Close()
		t.Fatal("account/leaf purpose substitution loaded")
	}
}
func TestIndependentNativeReceiptNoOverwrite(t *testing.T) {
	input, path := nativePrepareInput(t)
	if _, e := PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { return true }); e != nil {
		t.Fatal(e)
	}
	h, e := OpenACMENativePrepared(context.Background(), input)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	file := filepath.Join(path, acmeNativeReceiptName)
	before, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeACMENativeReceipt(h.vault, []byte(strings.Repeat("x", 30))); e == nil {
		t.Fatal("receipt overwritten")
	}
	after, e := os.ReadFile(file)
	final, fe := os.Stat(file)
	if e != nil || fe != nil || string(before) != string(after) || !os.SameFile(info, final) || final.Mode().Perm() != 0600 {
		t.Fatal("existing receipt changed", e, fe)
	}
}

// Cancels a real context at the post-create cancellation checkpoint, without
// clock or filesystem races. This affects only the test's caller context.
type nativeIndependentCancelContext struct {
	context.Context
	cancel context.CancelFunc
	calls  int
}

func (c *nativeIndependentCancelContext) Err() error {
	c.calls++
	if c.calls == 3 {
		c.cancel()
	}
	return c.Context.Err()
}
func TestIndependentNativePostCreateCancellationPreservesIncomplete(t *testing.T) {
	input, path := nativePrepareInput(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	controlled := &nativeIndependentCancelContext{Context: ctx, cancel: cancel}
	result, e := PrepareACMEKeyOnly(controlled, input, func(ACMENativePreparePlan) bool { return true })
	if e == nil || result.State != "incomplete" || ctx.Err() != context.Canceled {
		t.Fatal("post-create cancellation not incomplete", result, e)
	}
	before, e := os.ReadFile(filepath.Join(path, "vault.json"))
	if e != nil || len(before) == 0 {
		t.Fatal("partial vault not retained", e)
	}
	if _, e = os.Stat(filepath.Join(path, acmeNativeReceiptName)); !os.IsNotExist(e) {
		t.Fatal("cancelled material acknowledged", e)
	}
	called := false
	if _, e = PrepareACMEKeyOnly(context.Background(), input, func(ACMENativePreparePlan) bool { called = true; return true }); e == nil || called {
		t.Fatal("incomplete preparation retried")
	}
	after, e := os.ReadFile(filepath.Join(path, "vault.json"))
	if e != nil || string(before) != string(after) {
		t.Fatal("partial vault changed", e)
	}
}
