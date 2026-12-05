package acmeissuer

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
)

// DecodeRecoveryOrigin validates closed canonical bytes only. It grants no
// authority, native custody, remote acceptance or acknowledgement capability.
func DecodeRecoveryOrigin(raw []byte) (RecoveryOrigin, error) { return decodeRecoveryOrigin(raw) }
func DecodeRecoveryHistory(raw []byte) (RecoveryHistory, error) {
	var h RecoveryHistory
	if !recoveryCanonical(raw, &h) || validateRecoveryHistory(h) != nil {
		return RecoveryHistory{}, ErrDenied
	}
	return h, nil
}

// ValidateRecoveryResultChain validates public DER under the exact supplied
// origin's public trust manifest and leaf SPKI. validateChain uses time.Now via
// x509.Verify's default clock. No URL is fetched and no signing is performed.
// This is not proof of approval, an issued order or a persistence acknowledgement.
func ValidateRecoveryResultChain(o RecoveryOrigin, chain [][]byte) error {
	raw, e := json.Marshal(o)
	if e != nil {
		return e
	}
	o, e = decodeRecoveryOrigin(raw)
	if e != nil {
		return e
	}
	_, roots, e := recoveryTrust(o)
	if e != nil || len(chain) < 1 || len(chain) > 5 {
		return ErrDenied
	}
	total := 0
	for _, der := range chain {
		if len(der) == 0 || len(der) > 16384 {
			return ErrDenied
		}
		total += len(der)
	}
	if total > 64<<10 {
		return ErrDenied
	}
	leaf, e := x509.ParseCertificate(chain[0])
	if e != nil {
		return ErrDenied
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(sum[:]) != o.Intent.LeafSPKI {
		return ErrDenied
	}
	return validateChain(chain, leaf.RawSubjectPublicKeyInfo, o.Intent.Names, roots)
}
