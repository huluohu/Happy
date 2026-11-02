package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func intentBinding(t *testing.T, field string) Binding {
	t.Helper()
	values := []string{"synthetic-actor", "synthetic-session", "synthetic-epoch", "account.create", "{\"username\":\"synthetic-reader\"}"}
	if field == "actor" {
		values[0] += "-other"
	}
	if field == "session" {
		values[1] += "-other"
	}
	if field == "epoch" {
		values[2] += "-other"
	}
	if field == "operation" {
		values[3] = "account.delete"
	}
	if field == "parameters" {
		values[4] = "{}"
	}
	auth, version, config := uint64(1), uint64(2), uint64(3)
	if field == "auth" {
		auth++
	}
	if field == "identity" {
		version++
	}
	if field == "config" {
		config++
	}
	b, e := NewBinding(values[0], values[1], values[2], auth, version, config, values[3], values[4])
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestIntentBoundOneUseSecretCopiesInput(t *testing.T) {
	intents, e := NewIntents(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	secret := []byte("synthetic private handoff marker")
	reference, e := intents.Put(intentBinding(t, ""), secret)
	if e != nil || len(reference) != 64 {
		t.Fatal("handoff not stored", e)
	}
	clear(secret)
	for _, field := range []string{"actor", "session", "epoch", "operation", "parameters", "auth", "identity", "config"} {
		if value, e := intents.Take(reference, intentBinding(t, field)); e == nil || len(value) != 0 {
			t.Fatal("foreign binding obtained plaintext", field)
		}
	}
	value, e := intents.Take(reference, intentBinding(t, ""))
	if e != nil || string(value) != "synthetic private handoff marker" {
		t.Fatal("rightful intent unavailable", e)
	}
	clear(value)
	if value, e := intents.Take(reference, intentBinding(t, "")); e == nil || len(value) != 0 {
		t.Fatal("secret replayed")
	}
}
func TestIntentExpiryCapacityBoundsAndDrop(t *testing.T) {
	now := time.Unix(10, 0)
	intents, e := NewIntents(func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	binding := intentBinding(t, "")
	for _, size := range []int{0, 2049} {
		if _, e := intents.Put(binding, make([]byte, size)); e == nil {
			t.Fatal("unbounded material accepted", size)
		}
	}
	if _, e := intents.Put(Binding{}, []byte("synthetic")); e == nil {
		t.Fatal("empty binding accepted")
	}
	reference, e := intents.Put(binding, bytes.Repeat([]byte("x"), 2048))
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i < 64; i++ {
		if _, e := intents.Put(binding, []byte("synthetic")); e != nil {
			t.Fatal(i, e)
		}
	}
	if _, e := intents.Put(binding, []byte("synthetic")); e == nil {
		t.Fatal("unbounded intent count")
	}
	intents.Drop(reference)
	if _, e := intents.Take(reference, binding); e == nil {
		t.Fatal("dropped intent opened")
	}
	reference, e = intents.Put(binding, []byte("synthetic"))
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(3 * time.Minute)
	if value, e := intents.Take(reference, binding); e == nil || len(value) > 0 {
		t.Fatal("boundary-expired secret opened")
	}
	if _, e := intents.Put(binding, []byte("synthetic after cleanup")); e != nil {
		t.Fatal("expired capacity not released", e)
	}
}
func TestIntentConcurrentTakeCloseAndRestart(t *testing.T) {
	intents, e := NewIntents(nil)
	if e != nil {
		t.Fatal(e)
	}
	binding := intentBinding(t, "")
	reference, e := intents.Put(binding, []byte("synthetic"))
	if e != nil {
		t.Fatal(e)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, e := intents.Take(reference, binding)
			if e == nil {
				if string(value) != "synthetic" {
					t.Error("wrong plaintext")
				}
				wins.Add(1)
				clear(value)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("concurrent replay", wins.Load())
	}
	reference, e = intents.Put(binding, []byte("synthetic"))
	if e != nil {
		t.Fatal(e)
	}
	restarted, e := NewIntents(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.Close()
	if value, e := restarted.Take(reference, binding); e == nil || len(value) > 0 {
		t.Fatal("process restart revived old secret")
	}
	intents.Close()
	intents.Close()
	if _, e := intents.Put(binding, []byte("synthetic")); e == nil {
		t.Fatal("closed process accepted secret")
	}
	if value, e := intents.Take(reference, binding); e == nil || len(value) > 0 {
		t.Fatal("closed process revealed secret")
	}
}
func TestIntentGenericProjectionsDoNotExposeMaterialOrSession(t *testing.T) {
	intents, e := NewIntents(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	binding := intentBinding(t, "")
	reference, e := intents.Put(binding, []byte("synthetic private handoff marker"))
	if e != nil {
		t.Fatal(e)
	}
	for _, value := range []any{intents, binding, struct{ private Binding }{binding}, struct{ private *Intents }{intents}} {
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		outputs := []string{string(raw)}
		for _, format := range []string{"%v", "%+v", "%#v"} {
			outputs = append(outputs, fmt.Sprintf(format, value))
		}
		for _, output := range outputs {
			for _, sensitive := range []string{"synthetic-session", "synthetic private handoff marker", reference} {
				if strings.Contains(output, sensitive) {
					t.Fatal("generic projection leaked private intent")
				}
			}
		}
	}
}

func TestIntentRejectsCiphertextSwappedBetweenOpaqueReferences(t *testing.T) {
	now := time.Unix(10, 0)
	intents, e := NewIntents(func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	binding := intentBinding(t, "")
	first, e := intents.Put(binding, []byte("synthetic first secret"))
	if e != nil {
		t.Fatal(e)
	}
	second, e := intents.Put(binding, []byte("synthetic second secret"))
	if e != nil {
		t.Fatal(e)
	}
	// Same actor/operation/expiry must not make two opaque handoffs interchangeable.
	intents.data.entries[second] = intents.data.entries[first]
	if value, e := intents.Take(second, binding); e == nil || len(value) > 0 {
		clear(value)
		t.Fatal("encrypted material moved to another approved reference")
	}
}
func TestIntentRejectsAuthenticatedDataTampering(t *testing.T) {
	for _, part := range []string{"ciphertext", "nonce", "expiry"} {
		t.Run(part, func(t *testing.T) {
			intents, e := NewIntents(nil)
			if e != nil {
				t.Fatal(e)
			}
			defer intents.Close()
			binding := intentBinding(t, "")
			reference, e := intents.Put(binding, []byte("synthetic private marker"))
			if e != nil {
				t.Fatal(e)
			}
			value := intents.data.entries[reference]
			if bytes.Contains(value.ciphertext, []byte("synthetic private marker")) {
				t.Fatal("plaintext retained")
			}
			switch part {
			case "ciphertext":
				value.ciphertext[0] ^= 1
			case "nonce":
				value.nonce[0] ^= 1
			case "expiry":
				value.expires = value.expires.Add(time.Minute)
			}
			intents.data.entries[reference] = value
			if plain, e := intents.Take(reference, binding); e == nil || len(plain) > 0 {
				clear(plain)
				t.Fatal("corrupted envelope opened", part)
			}
		})
	}
}

func TestIntentRandomNonceKeyHasLifetimeSealLimit(t *testing.T) {
	now := time.Unix(10, 0)
	intents, e := NewIntents(func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	defer intents.Close()
	binding := intentBinding(t, "")
	intents.data.seals = (1 << 32) - 1
	reference, e := intents.Put(binding, []byte("synthetic final admissible envelope"))
	if e != nil {
		t.Fatal(e)
	}
	if intents.data.seals != 1<<32 {
		t.Fatal("seal count did not advance")
	}
	plain, e := intents.Take(reference, binding)
	if e != nil {
		t.Fatal(e)
	}
	clear(plain)
	now = now.Add(4 * time.Minute)
	intents.Drop(reference)
	if _, e := intents.Put(binding, []byte("synthetic over budget")); e == nil || e.Error() != "intent_key_exhausted" {
		t.Fatal("random nonce lifetime budget reset", e)
	}
}
