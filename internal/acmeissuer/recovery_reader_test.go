package acmeissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type recoveryAllow struct{ hook func() }

func (a *recoveryAllow) CheckRecovery(_ context.Context, _ RecoveryApproval) error {
	if a.hook != nil {
		a.hook()
	}
	return nil
}
func makeRecordedUnknown(t *testing.T) (*protocolFixture, Options, RecoveryHistory, *ownedHistoryDisk, RecoveryApproval) {
	t.Helper()
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	r := Request{ID: "reader-original", Binding: Binding{Owner: "owner", Session: "oldsession", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	origin := originForRequest(t, o, r)
	origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
	origin.IssuerCertificates = [][]byte{f.root.Raw}
	tr, _ := json.Marshal(origin.TransportCertificates)
	ir, _ := json.Marshal(origin.IssuerCertificates)
	origin.TransportTrust = recoveryHash(tr)
	origin.IssuerTrust = recoveryHash(ir)
	s := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir(), failAfterPhase: "finalize-intent"}
	if _, e = c.IssueRecorded(context.Background(), r, origin, s, approveRecoveryOrigin{}); !errors.Is(e, ErrUnknown) {
		t.Fatal(e)
	}
	c.Close()
	raw, e := s.Load(context.Background(), r.ID)
	if e != nil {
		t.Fatal(e)
	}
	var h RecoveryHistory
	if json.Unmarshal(raw, &h) != nil {
		t.Fatal("decode")
	}
	s = &ownedHistoryDisk{mu: s.mu, dir: s.dir}
	approval := RecoveryApproval{ID: "read-1", Owner: origin.Owner, Current: Binding{Owner: "owner", Session: "newsession", Revision: 2}, OriginalID: r.ID, PrefixHash: recoveryHash(raw), KID: f.url("account/1"), OrderURL: f.url("order/1"), AccountSPKI: origin.Intent.AccountSPKI, LeafSPKI: origin.Intent.LeafSPKI}
	return f, o, h, s, approval
}
func TestRecoveryReaderActualProducerReopenSingleRead(t *testing.T) {
	f, o, _, s, a := makeRecordedUnknown(t)
	before, _ := s.Load(context.Background(), a.OriginalID)
	f.mu.Lock()
	posts, orders, finalize := f.posts, f.orders, f.finalizePosts
	f.mu.Unlock()
	reader, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: a, Timeout: 3 * time.Second, MaxRequests: 8})
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	got, e := reader.Inspect(context.Background())
	if e != nil || got.Status != "ready" || !got.OriginalUnknown {
		t.Fatal(got, e)
	}
	if _, e = reader.Inspect(context.Background()); e == nil {
		t.Fatal("replayed read")
	}
	after, _ := s.Load(context.Background(), a.OriginalID)
	if string(before) != string(after) {
		t.Fatal("original prefix mutated/rebased")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != posts+1 || f.orders != orders || f.finalizePosts != finalize || f.certGets != 0 {
		t.Fatal("not single read-only order", f.posts-posts, f.finalizePosts-finalize)
	}
}
func TestRecoveryReaderRejectsLegacyAndConcurrentApproval(t *testing.T) {
	f, o, _, s, a := makeRecordedUnknown(t)
	opts := RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: a, Timeout: 3 * time.Second, MaxRequests: 8}
	first, e := OpenRecoveryReader(context.Background(), opts)
	if e != nil {
		t.Fatal(e)
	}
	second, e := OpenRecoveryReader(context.Background(), opts)
	if e != nil {
		t.Fatal(e)
	}
	defer first.Close()
	defer second.Close()
	if _, e = first.Inspect(context.Background()); e != nil {
		t.Fatal(e)
	}
	f.mu.Lock()
	n := f.posts
	f.mu.Unlock()
	if _, e = second.Inspect(context.Background()); !errors.Is(e, ErrUnknown) {
		t.Fatal("CAS loser accepted", e)
	}
	f.mu.Lock()
	if f.posts != n {
		t.Fatal("loser reached network")
	}
	f.mu.Unlock()
	s.mu.Lock()
	s.dir = t.TempDir()
	s.mu.Unlock()
	if _, e = OpenRecoveryReader(context.Background(), opts); e == nil {
		t.Fatal("empty source recovered")
	}
	_ = x509.NewCertPool()
}

func TestRecoveryReadJWSRejectsNullAndNonemptyPayload(t *testing.T) {
	r := &RecoveryReader{&recoveryReaderData{o: RecoveryReadOptions{Approval: RecoveryApproval{KID: "https://localhost:24443/acme/account/1", OrderURL: "https://localhost:24443/acme/order/1"}}}}
	protected, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": r.o.Approval.KID, "url": r.o.Approval.OrderURL, "nonce": "nonce"})
	enc := base64.RawURLEncoding.EncodeToString
	for _, payload := range []any{nil, 0, false, enc([]byte(`{}`))} {
		raw, _ := json.Marshal(map[string]any{"protected": enc(protected), "payload": payload, "signature": enc(make([]byte, 64))})
		if r.validReadJWS(raw) {
			t.Fatalf("invalid payload accepted type %T", payload)
		}
	}
}
func TestRecoveryReaderApprovalAndPrefixTamperingZeroPOST(t *testing.T) {
	f, o, h, s, a := makeRecordedUnknown(t)
	f.mu.Lock()
	before := f.posts
	f.mu.Unlock()
	for _, change := range []func(*RecoveryApproval){func(a *RecoveryApproval) { a.Owner.Epoch++ }, func(a *RecoveryApproval) { a.Owner.Installation = "other" }, func(a *RecoveryApproval) { a.Owner.Vault = "other" }, func(a *RecoveryApproval) { a.Current.Owner = "other" }, func(a *RecoveryApproval) { a.KID = f.url("account/2") }, func(a *RecoveryApproval) { a.OrderURL = f.url("order/2") }, func(a *RecoveryApproval) { a.AccountSPKI = a.LeafSPKI }, func(a *RecoveryApproval) { a.PrefixHash = strings.Repeat("f", 64) }} {
		bad := a
		change(&bad)
		if r, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: bad, Timeout: time.Second, MaxRequests: 8}); e == nil {
			r.Close()
			t.Fatal("bad approval accepted")
		}
	}
	r, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: a, Timeout: time.Second, MaxRequests: 8})
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	h.Origin.Intent.Names = []string{"foreign.test"}
	raw, _ := json.Marshal(h)
	if e = s.CompareAndSwap(context.Background(), a.OriginalID, a.PrefixHash, raw); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Inspect(context.Background()); e == nil {
		t.Fatal("original prefix rebased")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != before {
		t.Fatal("unauthorized signed POST")
	}
}
func TestRecoveryReaderRealProcessRestart(t *testing.T) {
	if path := os.Getenv("HAPPY_TEST_RECOVERY_CHILD"); path != "" {
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var in struct {
			Approval RecoveryApproval
			Key      []byte
			Dir      string
		}
		if json.Unmarshal(raw, &in) != nil {
			t.Fatal("child input")
		}
		key, e := x509.ParsePKCS8PrivateKey(in.Key)
		if e != nil {
			t.Fatal(e)
		}
		s := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: in.Dir}
		r, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: key.(crypto.Signer), Authority: &recoveryAllow{}, Approval: in.Approval, Timeout: 3 * time.Second, MaxRequests: 8})
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		if out, e := r.Inspect(context.Background()); e != nil || out.Status != "ready" {
			t.Fatal("child read", e)
		}
		return
	}
	f, o, _, s, a := makeRecordedUnknown(t)
	key, e := x509.MarshalPKCS8PrivateKey(o.AccountKey)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(struct {
		Approval RecoveryApproval
		Key      []byte
		Dir      string
	}{a, key, s.dir})
	path := filepath.Join(t.TempDir(), "private-child.json")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRecoveryReaderRealProcessRestart$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RECOVERY_CHILD="+path)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("owned child %v: %s", e, out)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finalizePosts != 0 || f.certGets != 0 {
		t.Fatal("child mutated original issuance")
	}
}
func TestRecoveryReaderPublicFormattingNeverExportsSigner(t *testing.T) {
	k := key(t)
	o := RecoveryReadOptions{AccountKey: k}
	raw, e := json.Marshal(o)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte(`"D"`)) || bytes.Contains(raw, []byte(k.D.String())) {
		t.Fatal("private scalar in options JSON")
	}
}
func TestRecoveryReaderBranchACKLossAndFinalCancellation(t *testing.T) {
	for _, at := range []string{"intent", "observed", "final-cancel"} {
		t.Run(at, func(t *testing.T) {
			f, o, _, s, a := makeRecordedUnknown(t)
			original, _ := s.Load(context.Background(), a.OriginalID)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			authority := &recoveryAllow{}
			if at == "final-cancel" {
				authority.hook = func() {
					raw, _ := s.Load(context.Background(), "recovery:"+a.OriginalID+":"+a.ID)
					var b recoveryBranchRecord
					_ = json.Unmarshal(raw, &b)
					if b.Phase == "observed" {
						cancel()
					}
				}
			} else {
				s.failBranchPhase = at
			}
			r, e := OpenRecoveryReader(ctx, RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: authority, Approval: a, Timeout: 3 * time.Second, MaxRequests: 8})
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			f.mu.Lock()
			before := f.posts
			f.mu.Unlock()
			out, e := r.Inspect(ctx)
			if !errors.Is(e, ErrUnknown) || out.Status != "" {
				t.Fatal("uncertain read published", out, e)
			}
			after, _ := s.Load(context.Background(), a.OriginalID)
			if !bytes.Equal(original, after) {
				t.Fatal("original unknown erased")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			want := 1
			if at == "intent" {
				want = 0
			}
			if f.posts-before != want {
				t.Fatal("unexpected wire count", f.posts-before, want)
			}
		})
	}
}
func TestRecoveryReaderStrictWireAndNoRetry(t *testing.T) {
	for _, mode := range []string{"redirect", "429", "503", "badNonce", "wrong-finalize", "wrong-name", "missing-nonce"} {
		t.Run(mode, func(t *testing.T) {
			f, o, _, s, a := makeRecordedUnknown(t)
			old := f.server.Config.Handler
			count := 0
			f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				if mode == "missing-nonce" && q.Method == "GET" {
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, `{"newAccount":"`+f.url("new-account")+`","newOrder":"`+f.url("new-order")+`"}`)
					return
				}
				if q.URL.String() == "/acme/order/1" {
					count++
					rec := httptest.NewRecorder()
					old.ServeHTTP(rec, q)
					body := rec.Body.String()
					for k, v := range rec.Header() {
						w.Header()[k] = v
					}
					switch mode {
					case "redirect":
						w.Header().Set("Location", f.url("order/2"))
						w.WriteHeader(302)
					case "429":
						w.WriteHeader(429)
					case "503":
						w.WriteHeader(503)
					case "badNonce":
						w.WriteHeader(400)
						body = `{"type":"urn:ietf:params:acme:error:badNonce"}`
					case "wrong-finalize":
						body = strings.ReplaceAll(body, f.url("finalize/1"), f.url("finalize/2"))
					case "wrong-name":
						body = strings.ReplaceAll(body, "owned.test", "foreign.test")
					}
					io.WriteString(w, body)
					return
				}
				old.ServeHTTP(w, q)
			})
			r, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: o.AccountKey, Authority: &recoveryAllow{}, Approval: a, Timeout: 3 * time.Second, MaxRequests: 8})
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			if out, e := r.Inspect(context.Background()); e == nil || out.Status != "" {
				t.Fatal("invalid wire published", mode, out, e)
			}
			want := 1
			if mode == "missing-nonce" {
				want = 0
			}
			if count != want {
				t.Fatal("automatic retry/fallback", count, want)
			}
		})
	}
}
func TestRecoveryReaderCloseJoinsSignerAndRejectsLatePublication(t *testing.T) {
	f, o, _, s, a := makeRecordedUnknown(t)
	block := &blockedSigner{Signer: o.AccountKey, entered: make(chan struct{}), release: make(chan struct{})}
	r, e := OpenRecoveryReader(context.Background(), RecoveryReadOptions{Store: s, AccountKey: block, Authority: &recoveryAllow{}, Approval: a, Timeout: 3 * time.Second, MaxRequests: 8})
	if e != nil {
		t.Fatal(e)
	}
	var release sync.Once
	unblock := func() { release.Do(func() { close(block.release) }) }
	t.Cleanup(func() { unblock(); r.Close() })
	done := make(chan error, 1)
	go func() { _, e := r.Inspect(context.Background()); done <- e }()
	select {
	case <-block.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("sign not reached")
	}
	closed := make(chan struct{})
	go func() { r.Close(); close(closed) }()
	deadline := time.After(2 * time.Second)
	for {
		r.mu.Lock()
		stopped := r.closed
		r.mu.Unlock()
		if stopped {
			break
		}
		select {
		case <-deadline:
			t.Fatal("close not started")
		default:
			runtime.Gosched()
		}
	}
	select {
	case <-closed:
		t.Fatal("close did not join signature lease")
	default:
	}
	unblock()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("close did not finish")
	}
	if e := <-done; e == nil {
		t.Fatal("cancelled sign published")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.finalizePosts != 0 || f.certGets != 0 {
		t.Fatal("unexpected effect")
	}
}
func TestRecoveryRecordedTrustCannotBeSubstituted(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r := Request{ID: "bad-trust", Binding: Binding{Owner: "owner", Session: "s", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	origin := originForRequest(t, o, r)
	origin.TransportCertificates = [][]byte{f.root.Raw}
	origin.IssuerCertificates = [][]byte{f.root.Raw}
	raw, _ := json.Marshal(origin.TransportCertificates)
	origin.TransportTrust = recoveryHash(raw)
	origin.IssuerTrust = recoveryHash(raw)
	s := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}
	if _, e = c.IssueRecorded(context.Background(), r, origin, s, approveRecoveryOrigin{}); e == nil {
		t.Fatal("trust manifest mismatch allowed")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 0 {
		t.Fatal("trust mismatch dispatched")
	}
}
