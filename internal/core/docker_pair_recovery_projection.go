package core

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"time"
)

// ProjectDockerPairRecovery produces only fresh local-account state for the
// stock two-root offline recovery profile. The caller must authenticate the
// archive pair and validate the separate file catalog and every payload byte;
// this function neither copies a file nor grants a runtime capability.
func ProjectDockerPairRecovery(raw, marker, registration []byte, username, password string) ([]byte, error) {
	return projectDockerPairRecovery(raw, marker, registration, username, password, "")
}

// ProjectDockerMountedPairRecovery only produces offline application bytes.
// The caller must independently validate the mounted V9 pair and bind the
// exact archive registration before using these bytes in an import-only plan.
func ProjectDockerMountedPairRecovery(raw, marker, registration []byte, username, password string) ([]byte, error) {
	return projectDockerPairRecovery(raw, marker, registration, username, password, ownedFolderLargeMediaV1)
}

func projectDockerPairRecovery(raw, marker, registration []byte, username, password, profile string) ([]byte, error) {
	refuse := fail("docker_pair_recovery_projection_refused")
	s, binding, err := inspectDockerPairRecoveryState(raw, marker, registration, profile)
	if err != nil {
		return nil, refuse
	}
	account, ok, err := s.Identity.VerifyPassword(username, password)
	if err != nil || !ok || account.ID != binding.Owner || account.Role != "owner" || account.Scoped {
		return nil, refuse
	}
	freshBook, err := s.Identity.AdvanceRecoveredAuthorization()
	if err != nil {
		return nil, refuse
	}
	// Positive projection: no job, recovery journal, transport material,
	// enrollment, legacy login token or private feature policy from the source
	// is implicitly included when another field is added to diskState later.
	fresh := diskState{State: State{
		Schema: 3, Version: s.Version, AppliedVersion: s.AppliedVersion,
		Services: []Spec{}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{},
		Runtime: map[string]string{},
	}, Identity: &freshBook, Keys: map[string]string{}}
	out, err := json.Marshal(fresh)
	if err != nil {
		return nil, refuse
	}
	if _, err = localDecodeState(out); err != nil {
		clear(out)
		return nil, refuse
	}
	return out, nil
}

// CheckDockerPairRecoveryProfile is an offline structural check. It never
// verifies a password, rotates an identity, or emits a projected state.
func CheckDockerPairRecoveryProfile(raw, marker, registration []byte) error {
	_, _, err := inspectDockerPairRecoveryState(raw, marker, registration, "")
	return err
}

func inspectDockerPairRecoveryState(raw, marker, registration []byte, profile string) (diskState, ownedFolderRegistration, error) {
	refuse := fail("docker_pair_recovery_projection_refused")
	if !bytes.Equal(marker, []byte(identityMarker)) || len(registration) == 0 || len(registration) > 4096 {
		return diskState{}, ownedFolderRegistration{}, refuse
	}
	binding, valid := decodeOwnedFolderRegistration(registration)
	if !valid || (profile != "" && profile != ownedFolderLargeMediaV1) ||
		binding.MediaRoot != "/var/lib/happy-storage" || binding.LargeMediaProfile != profile {
		return diskState{}, ownedFolderRegistration{}, refuse
	}
	s, err := localDecodeState(raw)
	if err != nil || s.Identity == nil || s.WriteBlocked || !enrolledStateSchema(s.Schema) ||
		s.Identity.Epoch() != binding.Epoch || !stockDockerPairRecoveryState(s) {
		return diskState{}, ownedFolderRegistration{}, refuse
	}
	for _, account := range s.Identity.Accounts() {
		if account.ID == binding.Owner && account.Role == "owner" && !account.Scoped &&
			!account.Disabled && !account.Deleted {
			return s, binding, nil
		}
	}
	return diskState{}, ownedFolderRegistration{}, refuse
}

func stockDockerPairRecoveryState(s diskState) bool {
	// This limited profile may retire authentication/certificate grants, but
	// it cannot silently drop configured services or a live durable workflow.
	// The old backup remains unchanged for review with a future exact profile.
	if len(s.Services) != 0 || len(s.TLSListeners) != 0 || s.AutoDNS != nil || s.Terminal != nil || s.OIDC != nil ||
		s.FTP != nil || s.WAF != nil || s.DLNA != nil || s.Rclone != nil || s.PrivateFiles != nil ||
		len(s.WebDAVResources) != 0 || s.Cloudflared != nil || s.Docker != nil || s.FrontendPairRenewal != nil ||
		s.FrontendDevices != nil {
		return false
	}
	for _, h := range s.Snapshots {
		if len(h.Services) != 0 {
			return false
		}
	}
	for _, job := range s.Jobs {
		if job.Status == "running" || job.Status == "unknown" {
			return false
		}
	}
	return true
}

// VerifyDockerPairRecoveryTLS rejects reused source TLS authority and validates
// the new localhost HTTPS material before any live restored service is started.
func VerifyDockerPairRecoveryTLS(newInput, newCA, oldLeaf, oldCA []byte, now time.Time) error {
	refuse := fail("docker_pair_recovery_tls_refused")
	certPEM, keyPEM, chain, err := managementTLSMaterial(newInput, "localhost")
	if err != nil {
		return refuse
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return refuse
	}
	roots, err := parsePublicCertificates(newCA)
	if err != nil || len(roots) != 1 || !roots[0].IsCA {
		return refuse
	}
	previousLeaf, err := parsePublicCertificates(oldLeaf)
	if err != nil {
		return refuse
	}
	previousCA, err := parsePublicCertificates(oldCA)
	if err != nil {
		return refuse
	}
	for _, authority := range append(previousLeaf, previousCA...) {
		if bytes.Equal(chain[0].RawSubjectPublicKeyInfo, authority.RawSubjectPublicKeyInfo) ||
			bytes.Equal(roots[0].RawSubjectPublicKeyInfo, authority.RawSubjectPublicKeyInfo) {
			return refuse
		}
	}
	pool, intermediates := x509.NewCertPool(), x509.NewCertPool()
	pool.AddCert(roots[0])
	for _, cert := range chain[1:] {
		intermediates.AddCert(cert)
	}
	if _, err = chain[0].Verify(x509.VerifyOptions{
		DNSName: "localhost", CurrentTime: now, Roots: pool, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return refuse
	}
	return nil
}
