package core

import "time"

// These DTOs expose preview metadata only, never native paths, keys or trust.
type ACMEDraft struct {
	Operation           string   `json:"operation"`
	Installation        string   `json:"installation"`
	Account             string   `json:"account"`
	SourceService       string   `json:"sourceService"`
	LeafID              string   `json:"leafId"`
	CertificateName     string   `json:"certificateName"`
	Names               []string `json:"names"`
	Version             uint64   `json:"version"`
	PreviousFingerprint string   `json:"previousFingerprint"`
	AcceptTerms         bool     `json:"acceptTerms"`
}
type ACMEStatus struct {
	Available          bool   `json:"available"`
	Runtime            string `json:"runtime"`
	Installation       string `json:"installation,omitempty"`
	ExecutionAvailable bool   `json:"executionAvailable"`
	BlockedReason      string `json:"blockedReason"`
}
type ACMEReview struct {
	ID                  string    `json:"id"`
	Operation           string    `json:"operation"`
	Installation        string    `json:"installation"`
	Issuer              string    `json:"issuer"`
	Account             string    `json:"account"`
	SourceService       string    `json:"sourceService"`
	SourceHost          string    `json:"sourceHost"`
	SourceHash          string    `json:"sourceHash"`
	LeafID              string    `json:"leafId"`
	CertificateName     string    `json:"certificateName"`
	Names               []string  `json:"names"`
	Version             uint64    `json:"version"`
	PreviousFingerprint string    `json:"previousFingerprint"`
	AcceptTerms         bool      `json:"acceptTerms"`
	ConfigVersion       uint64    `json:"configVersion"`
	IdentityVersion     uint64    `json:"identityVersion"`
	InstallationHash    string    `json:"installationHash"`
	AccountSPKI         string    `json:"accountSPKI"`
	LeafSPKI            string    `json:"leafSPKI"`
	TransportTrust      string    `json:"transportTrust"`
	IssuerTrust         string    `json:"issuerTrust"`
	Expires             time.Time `json:"expires"`
	Executable          bool      `json:"executable"`
	BlockedReason       string    `json:"blockedReason"`
}
