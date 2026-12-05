package acmeissuer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func independentIntent(t *testing.T, o Options, r Request) Intent {
	t.Helper()
	account, e := publicKey(o.AccountKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := publicKey(r.LeafKey)
	if e != nil {
		t.Fatal(e)
	}
	ah, lh := sha256.Sum256(account), sha256.Sum256(leaf)
	purpose := "issue"
	if r.PreviousFingerprint != "" {
		purpose = "renew"
	}
	return Intent{Purpose: purpose, ID: r.ID, Binding: r.Binding, Names: append([]string(nil), r.Names...), DirectoryURL: o.DirectoryURL, Address: o.Address, TermsURL: o.TermsURL, AccountSPKI: hex.EncodeToString(ah[:]), LeafSPKI: hex.EncodeToString(lh[:]), PreviousFingerprint: r.PreviousFingerprint}
}
func independentRequest(t *testing.T, id string) Request {
	return Request{ID: id, Binding: Binding{"independent-owner", "independent-session", 71}, Names: []string{"owned.test"}, LeafKey: key(t)}
}
func TestIndependentFrozenPurposeAndJournalDigestSurviveCallerAndCallbackMutation(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	j := &memoryJournal{}
	o := options(t, f, b, &allowAuthority{}, j)
	r := independentRequest(t, "independent-immutable")
	expected := independentIntent(t, o, r)
	var calls atomic.Int32
	var once sync.Once
	o.Authority = independentAuthority(func(_ context.Context, got Intent) error {
		calls.Add(1)
		if !reflect.DeepEqual(got, expected) {
			return ErrDenied
		}
		got.Names[0] = "callback-unapproved.test"
		once.Do(func() { r.Names[0] = "caller-unapproved.test" })
		return nil
	})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	leaf := r.LeafKey
	out, e := c.Issue(context.Background(), r)
	if e != nil || len(out.Chain) != 2 || f.orders != 1 || f.checks != 1 || calls.Load() < 8 {
		t.Fatalf("immutable real issuance lost %v calls=%d", e, calls.Load())
	}
	verifyIssuedHandshake(t, out.Chain, leaf, f.issuerRoots)
	raw, _ := json.Marshal(expected)
	digest := sha256.Sum256(raw)
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.records) != 2 {
		t.Fatal("intent/issued records missing")
	}
	for _, record := range j.records {
		if record.IntentSHA256 != hex.EncodeToString(digest[:]) {
			t.Fatal("journal digest not original complete scope")
		}
	}
}
func TestIndependentEveryApprovedPurposeFieldIsAvailableBeforeNetwork(t *testing.T) {
	for _, field := range []string{"Purpose", "ID", "Owner", "Session", "Revision", "Names", "DirectoryURL", "Address", "TermsURL", "AccountSPKI", "LeafSPKI", "PreviousFingerprint"} {
		t.Run(field, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
			r := independentRequest(t, "independent-purpose")
			expected := independentIntent(t, o, r)
			switch field {
			case "Purpose":
				expected.Purpose = "renew"
			case "ID":
				expected.ID = "other-id"
			case "Owner":
				expected.Binding.Owner = "other-owner"
			case "Session":
				expected.Binding.Session = "other-session"
			case "Revision":
				expected.Binding.Revision++
			case "Names":
				expected.Names = []string{"other.test"}
			case "DirectoryURL":
				expected.DirectoryURL += "/other"
			case "Address":
				expected.Address = "127.0.0.2:44444"
			case "TermsURL":
				expected.TermsURL = f.url("terms-approved")
			case "AccountSPKI":
				expected.AccountSPKI = "different-account"
			case "LeafSPKI":
				expected.LeafSPKI = "different-leaf"
			case "PreviousFingerprint":
				expected.PreviousFingerprint = "other-original"
			}
			var checked atomic.Bool
			o.Authority = independentAuthority(func(_ context.Context, got Intent) error {
				checked.Store(true)
				if !reflect.DeepEqual(got, expected) {
					return ErrDenied
				}
				return nil
			})
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			out, e := c.Issue(context.Background(), r)
			if !checked.Load() || e != ErrDenied || len(out.Chain) != 0 || f.n != 0 {
				t.Fatalf("purpose %s missing before effect: checked=%v err=%v n=%d", field, checked.Load(), e, f.n)
			}
		})
	}
}

type independentSigner struct {
	mu               sync.Mutex
	public, sign     *ecdsa.PrivateKey
	switchAfter      *ecdsa.PrivateKey
	blockPublic      bool
	entered, release chan struct{}
}

func (s *independentSigner) Public() crypto.PublicKey {
	s.mu.Lock()
	block := s.blockPublic
	entered, release := s.entered, s.release
	k := s.public
	s.mu.Unlock()
	if block {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}
	return k.Public()
}
func (s *independentSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	k, after := s.sign, s.switchAfter
	s.mu.Unlock()
	v, e := k.Sign(r, d, o)
	if after != nil {
		s.mu.Lock()
		s.public = after
		s.mu.Unlock()
	}
	return v, e
}
func TestIndependentSignerSubstitutionAndLocalVerificationStopBeforeEffect(t *testing.T) {
	for _, stage := range []string{"account-before-issue", "account-wrong-signature", "account-after-sign", "leaf-wrong-signature", "leaf-after-sign"} {
		t.Run(stage, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
			r := independentRequest(t, "independent-signer")
			accountKey := o.AccountKey.(*ecdsa.PrivateKey)
			approved := accountKey
			if stage == "leaf-wrong-signature" || stage == "leaf-after-sign" {
				approved = r.LeafKey.(*ecdsa.PrivateKey)
			}
			replacement := key(t)
			s := &independentSigner{public: approved, sign: approved}
			if stage == "account-wrong-signature" || stage == "leaf-wrong-signature" {
				s.sign = replacement
			}
			if stage == "account-after-sign" || stage == "leaf-after-sign" {
				s.switchAfter = replacement
			}
			if stage == "leaf-wrong-signature" || stage == "leaf-after-sign" {
				r.LeafKey = s
			} else {
				o.AccountKey = s
			}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			if stage == "account-before-issue" {
				s.public = replacement
				s.sign = replacement
			}
			out, e := c.Issue(context.Background(), r)
			if e == nil || len(out.Chain) != 0 || f.finalizePosts != 0 {
				t.Fatalf("signer mutation escaped: %s err=%v finalize=%d", stage, e, f.finalizePosts)
			}
			if stage[:7] == "account" && f.posts != 0 {
				t.Fatalf("account mutation reached real JWS endpoint: %d", f.posts)
			}
		})
	}
}
func TestIndependentCloseJoinsPublicValidationLease(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	k := o.AccountKey.(*ecdsa.PrivateKey)
	s := &independentSigner{public: k, sign: k, entered: make(chan struct{}, 1), release: make(chan struct{})}
	o.AccountKey = s
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	s.blockPublic = true
	done := make(chan error, 1)
	go func() { _, e := c.Issue(context.Background(), independentRequest(t, "independent-public")); done <- e }()
	select {
	case <-s.entered:
	case <-time.After(time.Second):
		t.Fatal("Public lease not entered")
	}
	closed := make(chan struct{})
	go func() { c.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("Close escaped active Public lease")
	case <-time.After(20 * time.Millisecond):
	}
	close(s.release)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Public lease not joined")
	}
	if e := <-done; e == nil || f.posts != 0 {
		t.Fatal("closed Public admission reached CA")
	}
}

func TestIndependentSameOriginRoleAndOrderConfusionStopsNextRequest(t *testing.T) {
	for _, mode := range []string{"directory-alias", "order-finalize-alias", "order-identifiers", "order-location", "challenge-role-alias", "cert-role-alias"} {
		t.Run(mode, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			independentResponseMutation(f, func(r *http.Request, rec *httptest.ResponseRecorder) {
				if mode == "directory-alias" && r.URL.Path == "/acme/directory" {
					var v map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &v)
					v["newOrder"] = v["newAccount"]
					rec.Body.Reset()
					_ = json.NewEncoder(rec.Body).Encode(v)
				}
				mutate := mode == "order-finalize-alias" && r.URL.Path == "/acme/new-order" || mode == "order-identifiers" && r.URL.Path == "/acme/order/1" || mode == "challenge-role-alias" && r.URL.Path == "/acme/authz/1" || mode == "cert-role-alias" && r.URL.Path == "/acme/finalize/1"
				if mutate {
					var v map[string]any
					_ = json.Unmarshal(rec.Body.Bytes(), &v)
					switch mode {
					case "order-finalize-alias":
						v["finalize"] = f.url("new-account")
					case "order-identifiers":
						v["identifiers"] = []map[string]string{{"type": "dns", "value": "other.test"}}
					case "challenge-role-alias":
						v["challenges"].([]any)[0].(map[string]any)["url"] = f.url("order/1")
					case "cert-role-alias":
						v["certificate"] = f.url("authz/1")
					}
					rec.Body.Reset()
					_ = json.NewEncoder(rec.Body).Encode(v)
				}
				if mode == "order-location" && r.URL.Path == "/acme/order/1" {
					rec.Header().Set("Location", f.url("order/not-original"))
				}
			})
			c, e := New(options(t, f, b, &allowAuthority{}, &memoryJournal{}))
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			out, e := c.Issue(context.Background(), independentRequest(t, "independent-role"))
			if e == nil || len(out.Chain) != 0 || f.certGets != 0 {
				t.Fatalf("same-origin capability confused: %s err=%v certGets=%d", mode, e, f.certGets)
			}
			if mode != "cert-role-alias" && f.finalizePosts != 0 {
				t.Fatalf("wrong endpoint reached finalize: %s", mode)
			}
			if mode == "directory-alias" && f.posts != 0 {
				t.Fatal("directory aliases reached signed write")
			}
		})
	}
}

type independentJournal struct {
	mu                                  sync.Mutex
	records                             []Record
	failIntent, failIssued, failUnknown bool
}

func (j *independentJournal) Save(_ context.Context, r Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.records = append(j.records, r)
	if j.failIntent && r.Phase == "intent" || j.failIssued && r.Phase == "issued" || j.failUnknown && r.Phase == "unknown" {
		return errors.New("owned write succeeded but acknowledgment failed")
	}
	return nil
}
func (j *independentJournal) Load(context.Context) ([]Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]Record(nil), j.records...), nil
}
func TestIndependentWrittenThenErrorJournalCannotRestoreAuthority(t *testing.T) {
	for _, phase := range []string{"intent", "issued", "issued-and-unknown"} {
		t.Run(phase, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
			j := &independentJournal{failIntent: phase == "intent", failIssued: phase != "intent", failUnknown: phase == "issued-and-unknown"}
			o.Journal = j
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := independentRequest(t, "independent-journal")
			out, e := c.Issue(context.Background(), r)
			expected := ErrUnknown
			if phase == "intent" {
				expected = ErrDenied
			}
			if !errors.Is(e, expected) || len(out.Chain) != 0 {
				t.Fatalf("after-write journal lost uncertainty %s %v", phase, e)
			}
			if phase == "intent" && f.n != 0 {
				t.Fatal("initial journal error dispatched")
			}
			if phase != "intent" {
				n := f.n
				r.ID = "independent-new-id"
				if _, e = c.Issue(context.Background(), r); e != ErrDenied || f.n != n {
					t.Fatal("post-effect unknown replayed with fresh ID")
				}
			}
			c.Close()
			o.Broker = NewBroker()
			reopened, e := New(o)
			if e != ErrUnknown {
				if reopened != nil {
					reopened.Close()
				}
				t.Fatalf("written journal was adopted %v", e)
			}
		})
	}
}
func TestIndependentPendingPollingCannotReplayMutationsOrExceedGlobalBudget(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	f.authPending = true
	original := f.server.Config.Handler
	var mu sync.Mutex
	counts := map[string]int{}
	f.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Retry-After", "-1")
		original.ServeHTTP(w, r)
	})
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	o.MaxRequests = 8
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	out, e := c.Issue(context.Background(), independentRequest(t, "independent-poll"))
	if e != ErrUnknown || len(out.Chain) != 0 || f.n > 8 || f.finalizePosts != 0 {
		t.Fatalf("poll escaped global budget: %v requests=%d finalize=%d", e, f.n, f.finalizePosts)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/acme/new-account", "/acme/new-order", "/acme/challenge/1"} {
		if counts[path] != 1 {
			t.Fatalf("mutation repeated: %s=%d", path, counts[path])
		}
	}
	if counts["/acme/authz/1"] < 2 {
		t.Fatal("real POST-as-GET polling was not exercised")
	}
}
func TestIndependentCallerIssuerRootMutationDoesNotBroadenPinnedPool(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	replacement, root, _ := roots(t)
	o.IssuerRoots.AddCert(root)
	f.root = root
	f.rootKey = replacement
	out, e := c.Issue(context.Background(), independentRequest(t, "independent-roots"))
	if e != ErrUnknown || len(out.Chain) != 0 || f.certGets != 1 {
		t.Fatalf("caller pool mutation changed validation trust: %v certGets=%d", e, f.certGets)
	}
}

// Compile-time proof these are real local software signers, not ACME client mocks.
var _ crypto.Signer = (*independentSigner)(nil)
