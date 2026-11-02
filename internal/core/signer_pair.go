package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

type SignerReference struct {
	ID       string
	Revision uint64
	Provider string
}

func (SignerReference) Format(s fmt.State, _ rune) { io.WriteString(s, "[signer reference redacted]") }
func (SignerReference) MarshalJSON() ([]byte, error) {
	return []byte(`"[signer reference redacted]"`), nil
}

// Internal only: neither this source nor its leases can be configured through
// product OpenOptions/HTTP/MCP. Concrete sources are synthetic test fixtures.
type signerPairBinding struct {
	Reference                                                           SignerReference
	Actor, Session, IdentityEpoch, Certificate, CertificateSHA256, SPKI string
	Version, IdentityVersion, AuthVersion                               uint64
}

func (signerPairBinding) Format(s fmt.State, _ rune) { io.WriteString(s, "[signer binding redacted]") }
func (signerPairBinding) MarshalJSON() ([]byte, error) {
	return []byte(`"[signer binding redacted]"`), nil
}

type signerPairSource interface {
	Acquire(context.Context, signerPairBinding) (signerPairLease, error)
}

// Lease callbacks are trusted bounded in-memory work and must not reenter the
// Gateway. Public returns an immutable lease snapshot; SignProof returns a
// fresh caller-owned signature slice (the verifier clears it). Close is
// mandatory, bounded and exactly once attempted; active crypto copies are not
// retroactively revoked or guaranteed erased by this contract.
type signerPairLease interface {
	Binding() signerPairBinding
	Public() crypto.PublicKey
	Check(context.Context) error
	SignProof(context.Context, string, []byte) ([]byte, error)
	Close() error
}
type CertificateSignerPairReport struct {
	Mode                string    `json:"mode"`
	Name                string    `json:"name"`
	Version             uint64    `json:"version"`
	ReferenceRevision   uint64    `json:"referenceRevision"`
	CertificateSHA256   string    `json:"certificateSHA256"`
	SPKISHA256          string    `json:"spkiSHA256"`
	Algorithm           string    `json:"algorithm"`
	ObservedAt          time.Time `json:"observedAt"`
	KeyPossession       string    `json:"keyPossession"`
	Trust               string    `json:"trust"`
	Revocation          string    `json:"revocation"`
	ActivationAvailable bool      `json:"activationAvailable"`
}

var errSignerPairLocked = errors.New("signer_locked")
var errSignerPairStale = errors.New("signer_reference_stale")
var signerReferenceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$`)

// This read-only proof is not a plan, grant, persistent reference or TLS service.
// Context deadlines require trusted source callbacks to cooperate; there is no
// goroutine kill or guarantee against a blocking/retaining provider implementation.
func (g *Gateway) InspectCertificateSignerPair(ctx context.Context, p Principal, name string, version uint64, fingerprint, hostname string, ref SignerReference) (report CertificateSignerPairReport, err error) {
	defer func() {
		if recover() != nil {
			report = CertificateSignerPairReport{}
			err = fail("signer_unavailable")
		}
	}()
	if e := g.authorizePrincipal(p, false); e != nil {
		return report, e
	}
	if p.Role != "owner" || p.Scoped {
		return report, fail("forbidden")
	}
	if ctx == nil || !namePattern.MatchString(name) || !signerReferenceName.MatchString(ref.ID) || ref.Provider != "synthetic-v1" || ref.Revision == 0 || ref.Revision > 9007199254740991 {
		return report, fail("signer_reference_invalid")
	}
	if ctx.Err() != nil {
		return report, fail("signer_cancelled")
	}
	select {
	case g.signerPairBudget <- struct{}{}:
		defer func() { <-g.signerPairBudget }()
	default:
		return report, fail("signer_busy")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return report, e
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return report, fail("recovery_required")
	}
	if g.state.Version != version {
		g.mu.Unlock()
		return report, fail("config_conflict")
	}
	var selected Spec
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == "certificate" && s.Enabled {
			selected = s
			break
		}
	}
	if selected.CertificateSHA256 == "" || selected.CertificateSHA256 != fingerprint {
		g.mu.Unlock()
		return report, fail("certificate_unavailable")
	}
	now := g.now()
	source := g.signerPairSource
	identityVersion := uint64(0)
	if g.state.Identity != nil {
		identityVersion = g.state.Identity.Version()
	}
	g.mu.Unlock()
	if source == nil {
		return report, fail("signer_unavailable")
	}
	observed, e := inspectPublicCertificates([]byte(selected.CertificatePEM), hostname, now)
	if e != nil || observed.SHA256 != fingerprint || hostname == "" || observed.HostnameStatus != "matched" || !observed.CurrentlyValid {
		return report, fail("certificate_not_usable")
	}
	certs, e := parsePublicCertificates([]byte(selected.CertificatePEM))
	if e != nil || len(certs) == 0 {
		return report, fail("certificate_not_usable")
	}
	leaf := certs[0]
	serverAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
			serverAuth = true
		}
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !serverAuth {
		return report, fail("certificate_not_usable")
	}
	algorithm := pairProofAlgorithm(leaf.PublicKey)
	if algorithm == "" {
		return report, fail("signer_algorithm_unavailable")
	}
	publicDER, e := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if e != nil {
		return report, fail("certificate_not_usable")
	}
	spki := sha256.Sum256(publicDER)
	binding := signerPairBinding{Reference: ref, Actor: p.Actor, Session: p.Session, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: identityVersion, Certificate: name, Version: version, CertificateSHA256: fingerprint, SPKI: hex.EncodeToString(spki[:])}
	lease, e := source.Acquire(ctx, binding)
	if lease != nil {
		defer func() {
			if closeErr := lease.Close(); closeErr != nil {
				report = CertificateSignerPairReport{}
				if err == nil {
					err = fail("signer_unavailable")
				}
			}
		}()
	}
	if e != nil || lease == nil {
		if ctx.Err() != nil {
			return report, fail("signer_cancelled")
		}
		return report, pairSourceError(e)
	}
	if ctx.Err() != nil {
		return report, fail("signer_cancelled")
	}
	if lease.Binding() != binding {
		return report, fail("signer_reference_unavailable")
	}
	if e = lease.Check(ctx); e != nil {
		return report, pairSourceError(e)
	}
	provided := lease.Public()
	if pairProofAlgorithm(provided) != algorithm {
		return report, fail("signer_pair_mismatch")
	}
	providedDER, e := x509.MarshalPKIXPublicKey(provided)
	if e != nil || subtle.ConstantTimeCompare(publicDER, providedDER) != 1 {
		return report, fail("signer_pair_mismatch")
	}
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return report, fail("signer_unavailable")
	}
	defer clear(nonce)
	challenge := pairChallenge(binding, nonce)
	defer clear(challenge)
	signature, e := lease.SignProof(ctx, algorithm, challenge)
	defer clear(signature)
	if e != nil {
		if ctx.Err() != nil {
			return report, fail("signer_cancelled")
		}
		return report, pairSourceError(e)
	}
	if ctx.Err() != nil {
		return report, fail("signer_cancelled")
	}
	if !verifyPairProof(leaf.PublicKey, algorithm, challenge, signature) {
		return report, fail("signer_pair_mismatch")
	}
	if e = lease.Check(ctx); e != nil {
		return report, pairSourceError(e)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.authorizeLocked(p, false); e != nil {
		return report, e
	}
	if g.state.WriteBlocked {
		return report, fail("recovery_required")
	}
	if g.state.Version != version {
		return report, fail("config_conflict")
	}
	currentIdentity := uint64(0)
	if g.state.Identity != nil {
		currentIdentity = g.state.Identity.Version()
	}
	if currentIdentity != identityVersion {
		return report, fail("config_conflict")
	}
	now = g.now()
	for _, cert := range certs {
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return report, fail("certificate_not_usable")
		}
	}
	if ctx.Err() != nil {
		return report, fail("signer_cancelled")
	}
	return CertificateSignerPairReport{Mode: "synthetic-contract", Name: name, Version: version, ReferenceRevision: ref.Revision, CertificateSHA256: fingerprint, SPKISHA256: binding.SPKI, Algorithm: algorithm, ObservedAt: now.UTC(), KeyPossession: "challenge_verified", Trust: "not_checked", Revocation: "not_checked", ActivationAvailable: false}, nil
}
func pairSourceError(e error) error {
	switch {
	case errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded):
		return fail("signer_cancelled")
	case errors.Is(e, errSignerPairLocked):
		return fail("signer_locked")
	case errors.Is(e, errSignerPairStale):
		return fail("signer_reference_stale")
	default:
		return fail("signer_unavailable")
	}
}
func pairProofAlgorithm(public crypto.PublicKey) string {
	switch key := public.(type) {
	case ed25519.PublicKey:
		if len(key) == ed25519.PublicKeySize {
			return "ed25519"
		}
	case *ecdsa.PublicKey:
		if key != nil && key.Curve == elliptic.P256() && key.X != nil && key.Y != nil && key.Curve.IsOnCurve(key.X, key.Y) {
			return "ecdsa-p256-sha256"
		}
	case *rsa.PublicKey:
		if key != nil && key.N != nil && key.N.BitLen() >= 2048 && key.N.BitLen() <= 4096 && key.E == 65537 {
			return "rsa-pss-sha256"
		}
	}
	return ""
}
func pairChallenge(b signerPairBinding, nonce []byte) []byte {
	out := []byte("happy:tls-signer-pair:v1\x00")
	for _, field := range []string{b.Reference.ID, b.Reference.Provider, b.Actor, b.Session, b.IdentityEpoch, b.Certificate, b.CertificateSHA256, b.SPKI} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	for _, value := range []uint64{b.Reference.Revision, b.Version, b.IdentityVersion, b.AuthVersion} {
		out = binary.BigEndian.AppendUint64(out, value)
	}
	out = append(out, nonce...)
	return out
}
func verifyPairProof(public crypto.PublicKey, algorithm string, challenge, signature []byte) bool {
	if len(signature) < 1 || len(signature) > 512 {
		return false
	}
	digest := sha256.Sum256(challenge)
	switch algorithm {
	case "ed25519":
		key, ok := public.(ed25519.PublicKey)
		return ok && len(signature) == 64 && ed25519.Verify(key, challenge, signature)
	case "ecdsa-p256-sha256":
		key, ok := public.(*ecdsa.PublicKey)
		return ok && len(signature) <= 72 && ecdsa.VerifyASN1(key, digest[:], signature)
	case "rsa-pss-sha256":
		key, ok := public.(*rsa.PublicKey)
		return ok && len(signature) == key.Size() && rsa.VerifyPSS(key, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}) == nil
	}
	return false
}
