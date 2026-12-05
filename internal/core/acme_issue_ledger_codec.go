package core

import (
	"crypto/x509"
	"encoding/json"
	"happy.local/happy/internal/acmeissuer"
	"reflect"
	"sort"
)

const acmeIssueLedgerBranch = "acme-issuance-ledger-v1"

func acmeIssueResultBranch(id string) string { return "acme-result-" + id }

// Public certificate bytes and immutable bindings only; not an authority proof.
type ACMEIssueResult struct {
	OriginalID   string   `json:"originalId"`
	OriginSHA256 string   `json:"originSHA256"`
	LeafRef      string   `json:"leafRef"`
	LeafSPKI     string   `json:"leafSPKI"`
	Chain        [][]byte `json:"chain"`
	Fingerprint  string   `json:"fingerprint"`
}
type acmeIssueEnvelope struct {
	Version       int                       `json:"version"`
	Origin        acmeissuer.RecoveryOrigin `json:"origin"`
	Records       []acmeissuer.Record       `json:"records"`
	HistorySHA256 string                    `json:"historySHA256"`
	ResultSHA256  string                    `json:"resultSHA256"`
}

func acmeIssueOriginValid(o acmeissuer.RecoveryOrigin) bool {
	raw, e := json.Marshal(o)
	if e != nil {
		return false
	}
	decoded, e := acmeissuer.DecodeRecoveryOrigin(raw)
	if e != nil || !reflect.DeepEqual(o, decoded) || !validWOLHex(o.Intent.ID, 48) || o.Intent.Purpose != "issue" || o.Intent.PreviousFingerprint != "" {
		return false
	}
	a, ok := acmeTrustManifest(o.TransportCertificates)
	if !ok || a != o.TransportTrust {
		return false
	}
	b, ok := acmeTrustManifest(o.IssuerCertificates)
	return ok && b == o.IssuerTrust
}
func acmeIssueHistory(raw []byte, o acmeissuer.RecoveryOrigin) (acmeissuer.RecoveryHistory, error) {
	h, e := acmeissuer.DecodeRecoveryHistory(raw)
	if e != nil || h.Steps == nil || !reflect.DeepEqual(h.Origin, o) {
		return h, fail("acme_issue_history_invalid")
	}
	return h, nil
}
func acmeIssueOrder(h acmeissuer.RecoveryHistory) string {
	for _, s := range h.Steps {
		if s.Phase == "order-observed" {
			return s.OrderURL
		}
	}
	return ""
}
func acmeIssuePhase(h acmeissuer.RecoveryHistory) string {
	if len(h.Steps) == 0 {
		return ""
	}
	return h.Steps[len(h.Steps)-1].Phase
}
func acmeIssueRecordValid(r acmeissuer.Record, o acmeissuer.RecoveryOrigin, h acmeissuer.RecoveryHistory, first bool) bool {
	if r.RenewalChain != "" || r.OrderBinding != "" || r.ID != o.Intent.ID || r.Binding != o.Intent.Binding || r.IntentSHA256 != acmeManagementHash(o.Intent) {
		return false
	}
	if first {
		return r.Phase == "intent" && r.OrderURL == "" && r.Fingerprint == ""
	}
	if r.OrderURL != "" && r.OrderURL != acmeIssueOrder(h) {
		return false
	}
	switch r.Phase {
	case "failed", "unknown":
		return r.Fingerprint == ""
	case "issued":
		return acmeIssuePhase(h) == "issued" && r.OrderURL != "" && validWOLHex(r.Fingerprint, 64)
	}
	return false
}

// Shape/binding verification is stable for historical metadata. Fresh commit
// and Result() separately run the original complete chain validator at Now.
// An expired result remains authenticated metadata; it is not silently erased.
func acmeIssueResultShape(r ACMEIssueResult, o acmeissuer.RecoveryOrigin) bool {
	if r.OriginalID != o.Intent.ID || r.OriginSHA256 != acmeManagementHash(o) || r.LeafRef != o.LeafRef || r.LeafSPKI != o.Intent.LeafSPKI || len(r.Chain) < 1 || len(r.Chain) > 5 {
		return false
	}
	total := 0
	var leaf *x509.Certificate
	for n, der := range r.Chain {
		if len(der) == 0 || len(der) > 16384 {
			return false
		}
		total += len(der)
		c, e := x509.ParseCertificate(der)
		if e != nil {
			return false
		}
		if n == 0 {
			leaf = c
		}
	}
	if total > 64<<10 || r.Fingerprint != certificateHash(r.Chain[0]) || certificateHash(leaf.RawSubjectPublicKeyInfo) != r.LeafSPKI || leaf.IsCA || len(leaf.IPAddresses) > 0 || len(leaf.EmailAddresses) > 0 || len(leaf.URIs) > 0 {
		return false
	}
	names := append([]string(nil), leaf.DNSNames...)
	sort.Strings(names)
	return reflect.DeepEqual(names, o.Intent.Names)
}
func acmeIssueDecodeEnvelope(raw []byte) (acmeIssueEnvelope, error) {
	var e acmeIssueEnvelope
	if len(raw) > 256<<10 || !acmeRecoveryCanonical(raw, &e) || e.Version != 1 || !acmeIssueOriginValid(e.Origin) || e.Records == nil || len(e.Records) > 2 || !validWOLHex(e.HistorySHA256, 64) || !validWOLHex(e.ResultSHA256, 64) {
		return e, fail("acme_issue_ledger_invalid")
	}
	return e, nil
}
