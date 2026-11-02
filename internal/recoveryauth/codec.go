package recoveryauth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"strings"
	"unicode/utf8"
)

func identifier(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("_.:-", c)) {
			return false
		}
	}
	return true
}
func lowerHex(s string, n int) bool {
	if len(s) != n || s == strings.Repeat("0", n) {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func validBinding(b Binding) bool {
	return identifier(b.Deployment) && identifier(b.Subject) && identifier(b.Target) && (b.Operation == "identity.recover" || b.Operation == "identity.resume") && b.TrustVersion > 0 && b.IdentityVersion > 0 && lowerHex(b.SourceHash, 64) && lowerHex(b.CandidateHash, 64) && lowerHex(b.ManifestHash, 64)
}
func decode(raw []byte) (proof, error) {
	var p proof
	if len(raw) == 0 || len(raw) > 4096 || !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return p, errDenied
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil {
		return proof{}, errDenied
	}
	canonical, e := json.Marshal(p)
	if e != nil || !bytes.Equal(canonical, raw) {
		return proof{}, errDenied
	}
	c := p.Challenge
	if c.Version != 1 || c.Purpose != "independent-Happy-recovery" || !identifier(c.Issuer) || !identifier(c.Epoch) || !identifier(c.KeyID) || !lowerHex(c.Nonce, 64) || c.Created < 1 || c.Created > 9007199254740811 || c.Expires != c.Created+180 || !validBinding(c.Binding) || !lowerHex(p.Signature, 128) {
		return proof{}, errDenied
	}
	return p, nil
}
func signatureBytes(p proof) []byte { b, _ := hex.DecodeString(p.Signature); return b }
func message(c payload) []byte      { b, _ := json.Marshal(c); return append([]byte(domain), b...) }
