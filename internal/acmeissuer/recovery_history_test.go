package acmeissuer

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
)

type historyMemory struct {
	mu    sync.Mutex
	data  map[string][]byte
	after bool
}

func (s *historyMemory) Load(_ context.Context, branch string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data[branch]...), nil
}
func (s *historyMemory) CompareAndSwap(_ context.Context, branch, expected string, next []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if recoveryHash(s.data[branch]) != expected {
		return ErrUnknown
	}
	s.data[branch] = append([]byte(nil), next...)
	if s.after {
		return ErrUnknown
	}
	return nil
}
func recoverySeed() RecoveryOrigin {
	h := strings.Repeat("a", 64)
	return RecoveryOrigin{NonceURL: "https://localhost:24443/acme/nonce", Version: 1, Owner: RecoveryOwner{Installation: "installation-1", Vault: "vault-1", OwnerID: "owner-1", Epoch: 1}, Intent: Intent{Purpose: "issue", ID: "operation-1", Binding: Binding{Owner: "owner-1", Session: "session-1", Revision: 1}, Names: []string{"owned.example"}, DirectoryURL: "https://localhost:24443/acme/directory", Address: "127.0.0.1:24443", AccountSPKI: h, LeafSPKI: strings.Repeat("b", 64)}, AccountRef: "account-1", LeafRef: "leaf-1", TransportTrust: h, IssuerTrust: h}
}
func TestRecoveryHistoryRequiresNewClosedOrigin(t *testing.T) {
	seed := recoverySeed()
	raw, _ := json.Marshal(seed)
	if _, e := decodeRecoveryOrigin(raw); e != nil {
		t.Fatal(e)
	}
	for _, raw := range [][]byte{[]byte(`{"ID":"old","Phase":"unknown"}`), append(raw, []byte(" {}")...), []byte(strings.Replace(string(raw), `"Version":1`, `"Version":2`, 1)), []byte(strings.Replace(string(raw), `"Vault":"vault-1"`, `"Vault":""`, 1)), []byte(strings.Replace(string(raw), `"AccountRef":"account-1"`, `"AccountRef":""`, 1)), []byte(strings.Replace(string(raw), `"Version":1`, `"Version":1,"extra":true`, 1))} {
		if _, e := decodeRecoveryOrigin(raw); e == nil {
			t.Fatalf("invalid origin accepted: %s", raw)
		}
	}
}
func TestRecoveryHistoryTransitionsAndACKFence(t *testing.T) {
	ctx := context.Background()
	s := &historyMemory{data: map[string][]byte{}}
	seed := recoverySeed()
	r, e := NewRecoveryRecorder(ctx, s, seed)
	if e != nil {
		t.Fatal(e)
	}
	seed.Intent.Names[0] = "changed.example"
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "account-observed", KID: "https://localhost:24443/acme/account/1"}); e == nil {
		t.Fatal("observation without prior intent accepted")
	}
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "account-intent"}); e != nil {
		t.Fatal(e)
	}
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "account-observed", KID: "https://localhost:24443/acme/account/1"}); e != nil {
		t.Fatal(e)
	}
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "order-intent"}); e != nil {
		t.Fatal(e)
	}
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "order-observed", OrderURL: "https://localhost:24443/acme/order/1", FinalizeURL: "https://localhost:24443/acme/finalize/1", AuthURLs: []string{"https://localhost:24443/acme/auth/1"}}); e != nil {
		t.Fatal(e)
	}
	raw, _ := s.Load(ctx, "operation-1")
	var history RecoveryHistory
	if json.Unmarshal(raw, &history) != nil || history.Origin.Intent.Names[0] != "owned.example" {
		t.Fatal("caller alias changed original intent")
	}
	s.after = true
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "finalize-intent"}); !errors.Is(e, ErrUnknown) {
		t.Fatal("lost ACK not unknown", e)
	}
	s.after = false
	before, _ := s.Load(ctx, "operation-1")
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "unknown"}); !errors.Is(e, ErrUnknown) {
		t.Fatal("fenced recorder resumed", e)
	}
	after, _ := s.Load(ctx, "operation-1")
	if string(before) != string(after) {
		t.Fatal("fenced write")
	}
	if _, e = NewRecoveryRecorder(ctx, s, recoverySeed()); !errors.Is(e, ErrUnknown) {
		t.Fatal("existing history overwritten", e)
	}
}
func TestRecoveryHistoryRejectsExternalWriterTakeover(t *testing.T) {
	ctx := context.Background()
	s := &historyMemory{data: map[string][]byte{}}
	r, e := NewRecoveryRecorder(ctx, s, recoverySeed())
	if e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	s.data["operation-1"] = []byte(`{"foreign":true}`)
	s.mu.Unlock()
	if e = r.Checkpoint(ctx, RecoveryCheckpoint{Phase: "account-intent"}); !errors.Is(e, ErrUnknown) {
		t.Fatal("foreign root silently rebased", e)
	}
}
func TestRecoveryHistoryNonceRoleCannotBecomeAccountOrOrder(t *testing.T) {
	o := recoverySeed()
	for _, which := range []string{"account", "order", "finalize", "authorization"} {
		t.Run(which, func(t *testing.T) {
			h := RecoveryHistory{Origin: o, Steps: []RecoveryCheckpoint{{Phase: "account-intent"}, {Phase: "account-observed", KID: "https://localhost:24443/acme/account/1"}, {Phase: "order-intent"}, {Phase: "order-observed", OrderURL: "https://localhost:24443/acme/order/1", FinalizeURL: "https://localhost:24443/acme/finalize/1", AuthURLs: []string{"https://localhost:24443/acme/auth/1"}}}}
			switch which {
			case "account":
				h.Steps[1].KID = o.NonceURL
			case "order":
				h.Steps[3].OrderURL = o.NonceURL
			case "finalize":
				h.Steps[3].FinalizeURL = o.NonceURL
			case "authorization":
				h.Steps[3].AuthURLs[0] = o.NonceURL
			}
			if validateRecoveryHistory(h) == nil {
				t.Fatal("nonce role alias accepted")
			}
		})
	}
}
