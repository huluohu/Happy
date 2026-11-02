package recoveryauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestUnavailable(t *testing.T) {
	for _, a := range []*Authority{NewUnavailable(), {}} {
		if _, err := a.Prepare(Binding{}); err == nil {
			t.Fatal("unconfigured prepare allowed")
		}
		if _, err := a.Reserve([]byte(`{"OSAdmin":true}`), Binding{}); err == nil {
			t.Fatal("unconfigured reserve allowed")
		}
		if _, err := a.MarkUncertain(nil, Binding{}); err == nil {
			t.Fatal("unconfigured uncertain allowed")
		}
		if _, err := a.Inspect(nil, Binding{}); err == nil {
			t.Fatal("unconfigured inspect allowed")
		}
	}
}

type memoryProvider struct {
	mu                    sync.Mutex
	s                     state
	failBefore, failAfter bool
	unknownBefore         bool
}

func (p *memoryProvider) snapshot() (state, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return clone(p.s), nil
}
func clone(s state) state {
	r := s
	r.records = maps.Clone(s.records)
	r.attempts = maps.Clone(s.attempts)
	return r
}
func (p *memoryProvider) update(f func(*state) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.unknownBefore {
		return errors.New("private uncertain provider detail")
	}
	if p.failBefore {
		return errNotApplied
	}
	next := clone(p.s)
	if err := f(&next); err != nil {
		return err
	}
	p.s = next
	if p.failAfter {
		return errors.New("private provider detail")
	}
	return nil
}
func fixture(t *testing.T) (*Authority, *memoryProvider, Binding, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{"deployment", "subject", "owner", "identity.recover", 1, 0, 1, strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)}
	var pk [32]byte
	copy(pk[:], pub)
	p := &memoryProvider{s: state{issuer: "issuer", epoch: "run1", wall: 1000, ticks: 100, records: map[recordKey]registration{{b.Deployment, b.Subject}: {keyID: "factor", publicKey: pk, kind: independent, active: true, version: 1}}, attempts: map[string]attempt{}}}
	return &Authority{p: p}, p, b, key
}
func signed(t *testing.T, a *Authority, b Binding, key ed25519.PrivateKey) []byte {
	t.Helper()
	c, e := a.Prepare(b)
	if e != nil {
		t.Fatal(e)
	}
	var pl payload
	if e = json.Unmarshal(c.Bytes(), &pl); e != nil {
		t.Fatal(e)
	}
	return encodeProof(pl, key)
}
func encodeProof(pl payload, key ed25519.PrivateKey) []byte {
	m, _ := json.Marshal(pl)
	raw, _ := json.Marshal(proof{pl, hex.EncodeToString(ed25519.Sign(key, append([]byte(domain), m...)))})
	return raw
}
func TestReserveReplayAndConcurrent(t *testing.T) {
	a, _, b, key := fixture(t)
	raw := signed(t, a, b, key)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			s, e := a.Reserve(raw, b)
			if e == nil {
				wins.Add(1)
				if s.ApplyAvailable || s.WriteGrantIssued || s.Mode != "validation-only" {
					t.Error("write grant")
				}
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal(wins.Load())
	}
	if _, e := a.Prepare(b); e == nil {
		t.Fatal("pending fence")
	}
	if _, e := a.MarkUncertain(raw, b); e != nil {
		t.Fatal(e)
	}
	s, e := a.Inspect(raw, b)
	if e != nil || s.Phase != "uncertain" {
		t.Fatal(s, e)
	}
}
func TestBindingAndProofRejection(t *testing.T) {
	a, p, b, key := fixture(t)
	raw := signed(t, a, b, key)
	for i := 0; i < 10; i++ {
		bad := b
		v := reflect.ValueOf(&bad).Elem().Field(i)
		if v.Kind() == reflect.String {
			v.SetString(v.String() + "x")
		} else {
			v.SetUint(v.Uint() + 1)
		}
		if _, e := a.Reserve(raw, bad); e == nil {
			t.Fatalf("binding %d", i)
		}
	}
	for _, bad := range [][]byte{append([]byte(" "), raw...), append(raw, ' '), bytes.Replace(raw, []byte(`"challenge":`), []byte(`"Challenge":`), 1), bytes.Replace(raw, []byte(`"signature":`), []byte(`"publicKey":"x","signature":`), 1), bytes.Repeat([]byte("x"), 4097), {0xff}, []byte(`{"x":"\ud800"}`)} {
		if _, e := a.Reserve(bad, b); e == nil {
			t.Fatal("malformed accepted")
		}
	}
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	var pr proof
	_ = json.Unmarshal(raw, &pr)
	if _, e := a.Reserve(encodeProof(pr.Challenge, wrong), b); e == nil {
		t.Fatal("self key")
	}
	p.mu.Lock()
	r := p.s.records[recordKey{b.Deployment, b.Subject}]
	r.kind = "os-admin"
	p.s.records[recordKey{b.Deployment, b.Subject}] = r
	p.mu.Unlock()
	if _, e := a.Reserve(raw, b); e == nil {
		t.Fatal("OS-only record")
	}
}
func TestClockRestartAndRevocation(t *testing.T) {
	for _, mode := range []string{"expiry", "rollback", "restart", "revoke", "rekey"} {
		t.Run(mode, func(t *testing.T) {
			a, p, b, key := fixture(t)
			raw := signed(t, a, b, key)
			p.mu.Lock()
			switch mode {
			case "expiry":
				p.s.wall += 180
			case "rollback":
				p.s.wall -= 1
				p.s.ticks += 180
			case "restart":
				p.s.epoch = "run2"
			case "revoke":
				r := p.s.records[recordKey{b.Deployment, b.Subject}]
				r.active = false
				p.s.records[recordKey{b.Deployment, b.Subject}] = r
			case "rekey":
				r := p.s.records[recordKey{b.Deployment, b.Subject}]
				r.version++
				p.s.records[recordKey{b.Deployment, b.Subject}] = r
			}
			p.mu.Unlock()
			if _, e := a.Reserve(raw, b); e == nil {
				t.Fatal(mode)
			}
		})
	}
	a, p, b, key := fixture(t)
	raw := signed(t, a, b, key)
	if _, e := a.Reserve(raw, b); e != nil {
		t.Fatal(e)
	}
	p.mu.Lock()
	p.s.wall += 1000
	p.s.epoch = "run2"
	p.mu.Unlock()
	again := &Authority{p: p}
	if s, e := again.Inspect(raw, b); e != nil || s.Phase != "reserved" {
		t.Fatal(s, e)
	}
	if _, e := again.Prepare(b); e == nil {
		t.Fatal("lost restart fence")
	}
}
func TestPersistenceFaults(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(fmt.Sprint(after), func(t *testing.T) {
			a, p, b, key := fixture(t)
			raw := signed(t, a, b, key)
			p.failBefore = !after
			p.failAfter = after
			s, e := a.Reserve(raw, b)
			if e == nil || s.WriteGrantIssued {
				t.Fatal(s, e)
			}
			p.failBefore = false
			p.failAfter = false
			s, e = (&Authority{p: p}).Inspect(raw, b)
			want := "issued"
			if after {
				want = "reserved"
			}
			if e != nil || s.Phase != want {
				t.Fatal(s, e)
			}
			if after {
				if _, e = a.Reserve(raw, b); e == nil {
					t.Fatal("replayed ambiguous reserve")
				}
			}
		})
	}
}
func TestCapacityEntropyAndRedaction(t *testing.T) {
	a, p, b, key := fixture(t)
	c, e := a.Prepare(b)
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []any{c, &c, struct{ C Challenge }{c}, a} {
		out := fmt.Sprintf("%+v %#v", v, v)
		if strings.Contains(out, b.SourceHash) || strings.Contains(out, "run1") {
			t.Fatal("private formatting", out)
		}
	}
	a.entropy = bytes.NewReader(nil)
	if _, e = a.Prepare(b); e == nil {
		t.Fatal("entropy failure")
	}
	a.entropy = nil
	for range 127 {
		if _, e = a.Prepare(b); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = a.Prepare(b); e == nil {
		t.Fatal("capacity")
	}
	p.mu.Lock()
	p.s.wall += 181
	p.s.ticks += 181
	p.mu.Unlock()
	raw := signed(t, a, b, key)
	if _, e = a.MarkUncertain(raw, b); e == nil {
		t.Fatal("issued promoted")
	}
}

func TestSignedPayloadTampering(t *testing.T) {
	for _, field := range []string{"Version", "Purpose", "Issuer", "Epoch", "KeyID", "Nonce", "Created", "Expires"} {
		t.Run(field, func(t *testing.T) {
			a, _, b, key := fixture(t)
			raw := signed(t, a, b, key)
			var pr proof
			_ = json.Unmarshal(raw, &pr)
			v := reflect.ValueOf(&pr.Challenge).Elem().FieldByName(field)
			switch v.Kind() {
			case reflect.String:
				v.SetString(v.String() + "x")
			case reflect.Int:
				v.SetInt(v.Int() + 1)
			case reflect.Int64:
				v.SetInt(v.Int() + 1)
			}
			if _, e := a.Reserve(encodeProof(pr.Challenge, key), b); e == nil {
				t.Fatal("even correctly resigned changed payload accepted")
			}
		})
	}
}
func TestStrictCanonicalPrivateProof(t *testing.T) {
	a, _, b, key := fixture(t)
	raw := signed(t, a, b, key)
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1.0`), 1),
		bytes.Replace(raw, []byte(`"purpose"`), []byte(`"purpos\u0065"`), 1),
		append(append([]byte(nil), raw...), []byte(`{}`)...),
		bytes.Replace(raw, []byte(`"signature":"`), []byte(`"signature":"A`), 1),
	} {
		if _, e := a.Reserve(bad, b); e == nil {
			t.Fatal("noncanonical")
		}
	}
	c, e := a.Prepare(b)
	if e != nil {
		t.Fatal(e)
	}
	snapshot := c.Bytes()
	snapshot[0] = 'x'
	if c.Bytes()[0] != '{' {
		t.Fatal("challenge mutable alias")
	}
	encoded, _ := json.Marshal(struct{ C Challenge }{c})
	if bytes.Contains(encoded, []byte(b.SourceHash)) {
		t.Fatal("JSON leak")
	}
	for _, e := range []error{errDenied, errUnavailable, errUnknown} {
		if strings.Contains(e.Error(), b.SourceHash) || strings.Contains(e.Error(), "private provider detail") {
			t.Fatal("error leak")
		}
	}
}
func TestDistinctChallengesCannotBypassFence(t *testing.T) {
	a, p, b, key := fixture(t)
	one := signed(t, a, b, key)
	two := signed(t, a, b, key)
	if _, e := a.Reserve(one, b); e != nil {
		t.Fatal(e)
	}
	if _, e := a.Reserve(two, b); e == nil {
		t.Fatal("second pending")
	}
	p.mu.Lock()
	v := p.s.attempts
	for k, at := range v {
		if at.phase == "reserved" {
			at.phase = "closed"
			v[k] = at
		}
	}
	p.mu.Unlock()
	if s, e := a.Inspect(one, b); e != nil || s.Phase != "closed" || s.ApplyAvailable || s.WriteGrantIssued {
		t.Fatal(s, e)
	}
	if _, e := a.Reserve(one, b); e == nil {
		t.Fatal("closed replay")
	}
	if _, e := a.Reserve(two, b); e != nil {
		t.Fatal("trusted closed fence should release", e)
	}
}
func TestNonceCollisionAndRegistryBudget(t *testing.T) {
	a, p, b, _ := fixture(t)
	a.entropy = bytes.NewReader(bytes.Repeat([]byte{1}, 64))
	if _, e := a.Prepare(b); e != nil {
		t.Fatal(e)
	}
	if _, e := a.Prepare(b); e == nil {
		t.Fatal("nonce overwrite")
	}
	p.mu.Lock()
	for i := range 128 {
		p.s.records[recordKey{fmt.Sprint(i), "extra"}] = registration{}
	}
	p.mu.Unlock()
	if _, e := a.Prepare(b); e == nil {
		t.Fatal("registry budget")
	}
}
func FuzzProofDecoder(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"x":"\ud800"}`))
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, e := decode(raw)
		if e == nil {
			round, _ := json.Marshal(p)
			if !bytes.Equal(round, raw) || len(raw) > 4096 {
				t.Fatal("noncanonical decoder")
			}
		}
	})
}

func TestBindingFormattingIsPrivate(t *testing.T) {
	_, _, b, _ := fixture(t)
	for _, value := range []any{b, &b, struct{ Binding Binding }{b}} {
		if strings.Contains(fmt.Sprintf("%+v %#v", value, value), b.SourceHash) {
			t.Fatal("private binding in formatted diagnostic")
		}
	}
}

func TestUnknownBeforeAndUncertainAfter(t *testing.T) {
	a, p, b, key := fixture(t)
	raw := signed(t, a, b, key)
	p.unknownBefore = true
	if _, e := a.Reserve(raw, b); e != errUnknown {
		t.Fatal(e)
	}
	p.unknownBefore = false
	if s, e := a.Inspect(raw, b); e != nil || s.Phase != "issued" {
		t.Fatal(s, e)
	}
	if _, e := a.Reserve(raw, b); e != nil {
		t.Fatal(e)
	}
	p.failAfter = true
	if _, e := a.MarkUncertain(raw, b); e != errUnknown {
		t.Fatal(e)
	}
	p.failAfter = false
	if s, e := (&Authority{p: p}).Inspect(raw, b); e != nil || s.Phase != "uncertain" {
		t.Fatal(s, e)
	}
	if _, e := a.Prepare(b); e == nil {
		t.Fatal("lost uncertain fence")
	}
	if _, e := a.MarkUncertain(raw, b); e != nil {
		t.Fatal("idempotent uncertain", e)
	}
}
