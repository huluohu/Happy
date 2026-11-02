package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCertificateSignerPairContractExists(t *testing.T) {
	g := openTest(t)
	if !reflect.ValueOf(g).MethodByName("InspectCertificateSignerPair").IsValid() {
		t.Fatal("typed certificate/signer pairing contract missing")
	}
}

// Every key here is freshly synthetic and never stored or supplied by a user.
type pairFixtureSource struct {
	mu                             sync.Mutex
	signer                         crypto.Signer
	ref                            SignerReference
	generation                     uint64
	locked, deleted                bool
	closes, acquires, signs        int
	failure                        error
	actor, object, panicPhase      string
	closeError, partialAcquire     bool
	acquireEntered, acquireRelease chan struct{}
	ignoreAcquireContext           bool
	corrupt                        bool
	entered                        chan struct{}
	release                        chan struct{}
	badBinding                     bool
	lyingPublic                    crypto.PublicKey
	cached                         []byte
	replay                         bool
}
type pairFixtureLease struct {
	source         *pairFixtureSource
	binding        signerPairBinding
	generation     uint64
	signer         crypto.Signer
	publicOverride crypto.PublicKey
	once           sync.Once
}

func (s *pairFixtureSource) Acquire(ctx context.Context, b signerPairBinding) (signerPairLease, error) {
	s.mu.Lock()
	s.acquires++
	phase := s.panicPhase
	entered, release, ignore := s.acquireEntered, s.acquireRelease, s.ignoreAcquireContext
	s.mu.Unlock()
	if phase == "acquire" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	if entered != nil {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if release != nil {
		if ignore {
			<-release
		} else {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil && !s.partialAcquire {
		return nil, s.failure
	}
	if s.locked {
		return nil, errSignerPairLocked
	}
	if s.deleted || s.ref != b.Reference || b.Actor != s.actor || b.Certificate != s.object {
		return nil, errSignerPairStale
	}
	lease := &pairFixtureLease{source: s, binding: b, generation: s.generation, signer: s.signer, publicOverride: s.lyingPublic}
	return lease, s.failure
}
func (l *pairFixtureLease) Binding() signerPairBinding {
	l.source.mu.Lock()
	defer l.source.mu.Unlock()
	if l.source.panicPhase == "binding" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	b := l.binding
	if l.source.badBinding {
		b.Session = "foreign"
	}
	return b
}
func (l *pairFixtureLease) Public() crypto.PublicKey {
	l.source.mu.Lock()
	phase := l.source.panicPhase
	l.source.mu.Unlock()
	if phase == "public" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	if l.publicOverride != nil {
		return l.publicOverride
	}
	return l.signer.Public()
}
func (l *pairFixtureLease) Check(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	l.source.mu.Lock()
	defer l.source.mu.Unlock()
	if l.source.panicPhase == "check" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	if l.source.locked {
		return errSignerPairLocked
	}
	if l.source.deleted || l.source.ref != l.binding.Reference || l.source.generation != l.generation {
		return errSignerPairStale
	}
	return nil
}
func (l *pairFixtureLease) SignProof(ctx context.Context, algorithm string, challenge []byte) ([]byte, error) {
	s := l.source
	s.mu.Lock()
	s.signs++
	entered, release, phase, replay, cached, corrupt := s.entered, s.release, s.panicPhase, s.replay, bytes.Clone(s.cached), s.corrupt
	s.mu.Unlock()
	if phase == "sign" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	if entered != nil {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if replay && cached != nil {
		return cached, nil
	}
	if corrupt {
		return []byte("PRIVATE-SIGNATURE-SENTINEL"), nil
	}
	var sig []byte
	var e error
	hash := sha256.Sum256(challenge)
	switch algorithm {
	case "ed25519":
		sig, e = l.signer.Sign(rand.Reader, challenge, crypto.Hash(0))
	case "ecdsa-p256-sha256":
		sig, e = l.signer.Sign(rand.Reader, hash[:], crypto.SHA256)
	case "rsa-pss-sha256":
		sig, e = l.signer.Sign(rand.Reader, hash[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	default:
		return nil, errors.New("bad synthetic algorithm")
	}
	if replay && e == nil {
		s.mu.Lock()
		s.cached = bytes.Clone(sig)
		s.mu.Unlock()
	}
	return sig, e
}
func (l *pairFixtureLease) Close() error {
	l.once.Do(func() { l.source.mu.Lock(); defer l.source.mu.Unlock(); l.source.closes++ })
	l.source.mu.Lock()
	defer l.source.mu.Unlock()
	if l.source.panicPhase == "close" {
		panic("PRIVATE-PANIC-SENTINEL")
	}
	if l.source.closeError {
		return errors.New("PRIVATE-CLOSE-SENTINEL")
	}
	return nil
}
func pairingFixture(t *testing.T) (*Gateway, Spec, *pairFixtureSource, time.Time) {
	t.Helper()
	leaf, root, key, now := certificateFixture(t, false)
	block, _ := pem.Decode(key)
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	g := openTest(t)
	g.now = func() time.Time { return now }
	s := importCertificate(t, g, "cert-pair", string(append(leaf, root...)))
	source := &pairFixtureSource{signer: parsed.(crypto.Signer), ref: SignerReference{ID: "synthetic-ref", Revision: 1, Provider: "synthetic-v1"}, generation: 1, actor: owner.Actor, object: s.Name}
	g.signerPairSource = source
	return g, s, source, now
}
func pairNow(t *testing.T, g *Gateway, s Spec, source *pairFixtureSource) (CertificateSignerPairReport, error) {
	t.Helper()
	state, e := g.Snapshot(owner)
	if e != nil {
		t.Fatal(e)
	}
	return g.InspectCertificateSignerPair(context.Background(), owner, s.Name, state.Version, s.CertificateSHA256, "example.test", source.ref)
}
func TestCertificateSignerPairRealChallengeNoGrantOrPersistence(t *testing.T) {
	g, s, source, _ := pairingFixture(t)
	before, _ := g.Snapshot(owner)
	beforePlans := len(g.plans)
	rawBefore, _ := json.Marshal(before)
	report, e := pairNow(t, g, s, source)
	if e != nil {
		t.Fatal("valid pair rejected", e)
	}
	if report.KeyPossession != "challenge_verified" || report.Mode != "synthetic-contract" || report.ActivationAvailable || report.Trust != "not_checked" || report.Revocation != "not_checked" || len(report.SPKISHA256) != 64 || report.CertificateSHA256 != s.CertificateSHA256 {
		t.Fatal("invented/missing proof", report)
	}
	after, _ := g.Snapshot(owner)
	rawAfter, _ := json.Marshal(after)
	if string(rawAfter) != string(rawBefore) || len(g.plans) != beforePlans || len(g.forwards) != 0 {
		t.Fatal("pairing mutated approval/config/runtime")
	}
	if source.closes != 1 || source.signs != 1 {
		t.Fatal("lease/proof", source.closes, source.signs)
	}
	ref := source.ref
	ref.ID = "PRIVATE-REFERENCE-SENTINEL"
	raw, _ := json.Marshal(ref)
	if strings.Contains(string(raw), ref.ID) || strings.Contains(fmt.Sprintf("%+v %#v", ref, ref), ref.ID) {
		t.Fatal("reference not redacted")
	}
}
func TestCertificateSignerPairRejectsMismatchAndErrorsWithoutLeak(t *testing.T) {
	g, s, source, _ := pairingFixture(t)
	_, wrong, _ := ed25519.GenerateKey(rand.Reader)
	source.signer = wrong
	if _, e := pairNow(t, g, s, source); e == nil {
		t.Fatal("wrong signer paired")
	}
	if source.closes != 1 {
		t.Fatal("mismatch lease leaked")
	}
	source.failure = errors.New("PRIVATE-ERROR-SENTINEL")
	_, e := pairNow(t, g, s, source)
	if e == nil || strings.Contains(e.Error(), "SENTINEL") {
		t.Fatal("source error leaked", e)
	}
}

func TestCertificateSignerPairAlgorithmsAndUsability(t *testing.T) {
	for _, algorithm := range []string{"ecdsa", "rsa", "p384", "client-only", "no-sign", "ca", "expired", "future"} {
		t.Run(algorithm, func(t *testing.T) {
			now := time.Now().UTC()
			var signer crypto.Signer
			switch algorithm {
			case "rsa":
				key, e := rsa.GenerateKey(rand.Reader, 2048)
				if e != nil {
					t.Fatal(e)
				}
				signer = key
			case "p384":
				key, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				signer = key
			default:
				key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				signer = key
			}
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			switch algorithm {
			case "client-only":
				cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
			case "no-sign":
				cert.KeyUsage = x509.KeyUsageKeyEncipherment
			case "ca":
				cert.IsCA = true
				cert.KeyUsage |= x509.KeyUsageCertSign
			case "expired":
				cert.NotAfter = now.Add(-time.Second)
			case "future":
				cert.NotBefore = now.Add(time.Minute)
			}
			der, e := x509.CreateCertificate(rand.Reader, cert, cert, signer.Public(), signer)
			if e != nil {
				t.Fatal(e)
			}
			g := openTest(t)
			g.now = func() time.Time { return now }
			s := importCertificate(t, g, "cert-pair", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
			source := &pairFixtureSource{signer: signer, actor: owner.Actor, object: s.Name, ref: SignerReference{ID: "synthetic-ref", Revision: 1, Provider: "synthetic-v1"}, generation: 1}
			g.signerPairSource = source
			report, e := pairNow(t, g, s, source)
			if algorithm == "ecdsa" || algorithm == "rsa" {
				if e != nil || report.KeyPossession != "challenge_verified" {
					t.Fatal(report, e)
				}
			} else if e == nil || report.KeyPossession != "" || source.acquires != 0 {
				t.Fatal("unusable cert reached source", report, e, source.acquires)
			}
		})
	}
}
func TestCertificateSignerPairLyingReplayAndCleanupFailures(t *testing.T) {
	for _, mode := range []string{"lying", "replay", "corrupt", "binding", "partial-error", "close-error", "acquire", "public", "check", "sign", "close"} {
		t.Run(mode, func(t *testing.T) {
			g, s, source, _ := pairingFixture(t)
			switch mode {
			case "lying":
				source.lyingPublic = source.signer.Public()
				_, key, _ := ed25519.GenerateKey(rand.Reader)
				source.signer = key
			case "replay":
				source.replay = true
				if _, e := pairNow(t, g, s, source); e != nil {
					t.Fatal(e)
				}
			case "corrupt":
				source.corrupt = true
			case "binding":
				source.badBinding = true
			case "partial-error":
				source.partialAcquire = true
				source.failure = errors.New("PRIVATE-ERROR-SENTINEL")
			case "close-error":
				source.closeError = true
			default:
				source.panicPhase = mode
			}
			report, e := pairNow(t, g, s, source)
			if e == nil || report.KeyPossession != "" || strings.Contains(fmt.Sprint(e, report), "PRIVATE-") {
				t.Fatal("invalid proof/leak", report, e)
			}
			expected := source.acquires
			if mode == "acquire" {
				expected = 0
			}
			if source.closes != expected || len(g.signerPairBudget) != 0 {
				t.Fatal("lease/admission leaked", source.closes, expected)
			}
		})
	}
}
func TestCertificateSignerPairPermissionsNilSourceAndNoGrant(t *testing.T) {
	g, s, source, _ := pairingFixture(t)
	state, _ := g.Snapshot(owner)
	version := state.Version
	check := func(p Principal, ref SignerReference, host string, v uint64, fp string, want string) {
		t.Helper()
		report, e := g.InspectCertificateSignerPair(context.Background(), p, s.Name, v, fp, host, ref)
		if e == nil || e.Error() != want || report.KeyPossession != "" {
			t.Fatal(want, report, e)
		}
	}
	viewer := owner
	viewer.Role = "viewer"
	check(viewer, source.ref, "example.test", version, s.CertificateSHA256, "forbidden")
	scoped := owner
	scoped.Scoped = true
	scoped.ServiceNames = map[string]bool{s.Name: true}
	check(scoped, source.ref, "example.test", version, s.CertificateSHA256, "forbidden")
	bad := owner
	bad.Actor = ""
	check(bad, source.ref, "example.test", version, s.CertificateSHA256, "unauthorized")
	check(owner, source.ref, "example.test", version+1, s.CertificateSHA256, "config_conflict")
	check(owner, source.ref, "example.test", version, "bad", "certificate_unavailable")
	check(owner, source.ref, "other.test", version, s.CertificateSHA256, "certificate_not_usable")
	for _, ref := range []SignerReference{{ID: "x", Provider: "real-provider", Revision: 1}, {ID: "x", Provider: "synthetic-v1", Revision: 0}, {ID: "x", Provider: "synthetic-v1", Revision: 9007199254740992}, {ID: "../escape", Provider: "synthetic-v1", Revision: 1}} {
		check(owner, ref, "example.test", version, s.CertificateSHA256, "signer_reference_invalid")
	}
	g.signerPairSource = nil
	check(owner, source.ref, "example.test", version, s.CertificateSHA256, "signer_unavailable")
	g.signerPairSource = source
	foreign := owner
	foreign.Actor = "other-owner"
	check(foreign, source.ref, "example.test", version, s.CertificateSHA256, "signer_reference_stale")
	source.locked = true
	check(owner, source.ref, "example.test", version, s.CertificateSHA256, "signer_locked")
	source.locked = false
	source.ref.Revision++
	ref := source.ref
	ref.Revision--
	check(owner, ref, "example.test", version, s.CertificateSHA256, "signer_reference_stale")
	source.deleted = true
	check(owner, source.ref, "example.test", version, s.CertificateSHA256, "signer_reference_stale")
	source.deleted = false
	if _, e := pairNow(t, g, s, source); e != nil {
		t.Fatal("failed calls did not recover", e)
	}
	binding := signerPairBinding{Reference: source.ref, Session: "PRIVATE-SESSION-SENTINEL"}
	raw, _ := json.Marshal(binding)
	if strings.Contains(string(raw), "SENTINEL") || strings.Contains(fmt.Sprintf("%+v %#v", binding, binding), "SENTINEL") {
		t.Fatal("binding leak")
	}
	before, _ := g.Snapshot(owner)
	path := g.path
	g.Close()
	fresh, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	after, _ := fresh.Snapshot(owner)
	if after.Version != before.Version || fresh.signerPairSource != nil {
		t.Fatal("pairing installed persistent custody")
	}
	_, e = fresh.InspectCertificateSignerPair(context.Background(), owner, s.Name, version, s.CertificateSHA256, "example.test", source.ref)
	code(t, e, "signer_unavailable")
}
func awaitPairSignal(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("synthetic source did not enter")
	}
}
func TestCertificateSignerPairConcurrentLifecycleAndState(t *testing.T) {
	for _, mode := range []string{"lock", "rotate", "delete", "cancel", "config", "closed", "fenced", "expired"} {
		t.Run(mode, func(t *testing.T) {
			g, s, source, now := pairingFixture(t)
			source.entered = make(chan struct{}, 1)
			source.release = make(chan struct{})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			state, _ := g.Snapshot(owner)
			ref := source.ref
			done := make(chan error, 1)
			go func() {
				report, e := g.InspectCertificateSignerPair(ctx, owner, s.Name, state.Version, s.CertificateSHA256, "example.test", ref)
				if report.KeyPossession != "" {
					done <- errors.New("late proof accepted")
					return
				}
				done <- e
			}()
			awaitPairSignal(t, source.entered)
			want := ""
			switch mode {
			case "lock":
				source.mu.Lock()
				source.locked = true
				source.mu.Unlock()
				want = "signer_locked"
			case "rotate":
				source.mu.Lock()
				source.ref.Revision++
				source.generation++
				source.mu.Unlock()
				want = "signer_reference_stale"
			case "delete":
				source.mu.Lock()
				source.deleted = true
				source.mu.Unlock()
				want = "signer_reference_stale"
			case "cancel":
				cancel()
				want = "signer_cancelled"
			case "config":
				importCertificate(t, g, "unrelated", s.CertificatePEM)
				want = "config_conflict"
			case "closed":
				g.Close()
				want = "closed"
			case "fenced":
				g.mu.Lock()
				g.state.WriteBlocked = true
				g.mu.Unlock()
				want = "recovery_required"
			case "expired":
				g.mu.Lock()
				g.now = func() time.Time { return now.Add(2 * time.Hour) }
				g.mu.Unlock()
				want = "certificate_not_usable"
			}
			close(source.release)
			select {
			case e := <-done:
				if e == nil || e.Error() != want {
					t.Fatal(want, e)
				}
			case <-time.After(time.Second):
				t.Fatal("proof did not complete")
			}
			source.mu.Lock()
			closed := source.closes
			source.mu.Unlock()
			if closed != 1 || len(g.signerPairBudget) != 0 {
				t.Fatal("concurrent cleanup", closed)
			}
		})
	}
}
func TestCertificateSignerPairAdmissionAndLateAcquire(t *testing.T) {
	g, s, source, _ := pairingFixture(t)
	state, _ := g.Snapshot(owner)
	source.acquireEntered = make(chan struct{}, 2)
	source.acquireRelease = make(chan struct{})
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, e := g.InspectCertificateSignerPair(context.Background(), owner, s.Name, state.Version, s.CertificateSHA256, "example.test", source.ref)
			done <- e
		}()
	}
	awaitPairSignal(t, source.acquireEntered)
	awaitPairSignal(t, source.acquireEntered)
	_, e := g.InspectCertificateSignerPair(context.Background(), owner, s.Name, state.Version, s.CertificateSHA256, "example.test", source.ref)
	code(t, e, "signer_busy")
	close(source.acquireRelease)
	for i := 0; i < 2; i++ {
		if e = <-done; e != nil {
			t.Fatal(e)
		}
	}
	if source.closes != 2 || source.acquires != 2 {
		t.Fatal("budget admission leak", source.closes, source.acquires)
	}
	source.acquireEntered = make(chan struct{}, 1)
	source.acquireRelease = make(chan struct{})
	source.ignoreAcquireContext = true
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, e := g.InspectCertificateSignerPair(ctx, owner, s.Name, state.Version, s.CertificateSHA256, "example.test", source.ref)
		done <- e
	}()
	awaitPairSignal(t, source.acquireEntered)
	cancel()
	close(source.acquireRelease)
	e = <-done
	code(t, e, "signer_cancelled")
	if source.closes != 3 || len(g.signerPairBudget) != 0 {
		t.Fatal("late lease not closed")
	}
	source.acquireEntered = nil
	source.acquireRelease = nil
	source.ignoreAcquireContext = false
	if _, e = pairNow(t, g, s, source); e != nil {
		t.Fatal("not recovered", e)
	}
}
func TestCertificateSignerPairRecomputesStoredMaterialFingerprint(t *testing.T) {
	g, s, source, _ := pairingFixture(t)
	g.mu.Lock()
	g.state.Services[0].CertificatePEM += "\n"
	g.mu.Unlock()
	report, e := pairNow(t, g, s, source)
	if e == nil || report.KeyPossession != "" || source.acquires != 0 {
		t.Fatal("changed bytes trusted by stale metadata", report, e, source.acquires)
	}
}
func TestCertificateSignerPairRegisteredAuthorityRevokedDuringProof(t *testing.T) {
	for _, mode := range []string{"role", "session"} {
		t.Run(mode, func(t *testing.T) {
			var g *Gateway
			var actor, controller Principal
			var approval AccountPlan
			var chosen ManagementSession
			if mode == "role" {
				gateway, p, second := accessGateway(t)
				g = gateway
				actor = p
				var e error
				controller, e = g.AuthenticateIdentity(second.Username, "synthetic persistent identity fixture", "signer-controller")
				if e != nil {
					t.Fatal(e)
				}
			} else {
				gateway, p := profileGateway(t)
				g = gateway
				controller = p
				if _, e := g.IssueManagementSession(p); e != nil {
					t.Fatal(e)
				}
				actor, chosen = issuedFixture(t, g, "signer-selected-session")
			}
			leaf, root, key, now := certificateFixture(t, false)
			g.now = func() time.Time { return now }
			plan, e := g.PreviewPublicCertificate(actor, "cert-pair", string(append(leaf, root...)), true)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = g.Execute(actor, plan.ID, "enrolled-cert-import"); e != nil {
				t.Fatal(e)
			}
			block, _ := pem.Decode(key)
			signer, e := x509.ParsePKCS8PrivateKey(block.Bytes)
			if e != nil {
				t.Fatal(e)
			}
			source := &pairFixtureSource{signer: signer.(crypto.Signer), actor: actor.Actor, object: plan.After.Name, ref: SignerReference{ID: "enrolled-synthetic", Provider: "synthetic-v1", Revision: 1}, generation: 1, entered: make(chan struct{}, 1), release: make(chan struct{})}
			g.signerPairSource = source
			if mode == "role" {
				approval, e = g.PreviewAccountChange(controller, AccountDraft{Operation: "access", TargetID: actor.Actor, Role: "viewer"}, "synthetic persistent identity fixture")
			} else {
				approval, e = g.PreviewSelectiveSessions(controller, SessionRevokeDraft{TargetID: actor.Actor, Mode: "one", SessionID: chosen.ID}, "synthetic persistent identity fixture")
			}
			if e != nil {
				t.Fatal(e)
			}
			state, e := g.Snapshot(actor)
			if e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() {
				report, e := g.InspectCertificateSignerPair(context.Background(), actor, plan.After.Name, state.Version, plan.After.CertificateSHA256, "example.test", source.ref)
				if report.KeyPossession != "" {
					done <- errors.New("revoked authority accepted")
					return
				}
				done <- e
			}()
			awaitPairSignal(t, source.entered)
			if _, e = g.ExecuteAccountChange(controller, approval.ID, "revoke-pair-authority"); e != nil {
				t.Fatal(e)
			}
			close(source.release)
			select {
			case e = <-done:
				code(t, e, "unauthorized")
			case <-time.After(time.Second):
				t.Fatal("revoked proof stalled")
			}
			if source.closes != 1 || len(g.signerPairBudget) != 0 {
				t.Fatal("revoked lease leaked")
			}
		})
	}
}
