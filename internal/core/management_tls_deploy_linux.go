//go:build linux

package core

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

// StageManagementTLS deploys an already issued, owner-private candidate for
// the native listener to pick up. It never contacts a CA or the listener.
func StageManagementTLS(origin, path, candidate, expected string) (string, error) {
	return stageManagementTLS(origin, path, candidate, expected, "", false, nil, false, nil)
}

// StageDueManagementTLS applies only the explicitly approved, already-issued
// replacement once the particular active leaf reaches the local renewal window.
func StageDueManagementTLS(origin, path, candidate, current, approved string) (bool, error) {
	return stageDueManagementTLS(origin, path, candidate, current, approved, false)
}

// StageDueManagementTLSChain keeps the key in the existing owner’s active
// file. The proposed replacement contains only public certificate PEM.
func StageDueManagementTLSChain(origin, path, candidate, current, approved string) (bool, error) {
	return stageDueManagementTLS(origin, path, candidate, current, approved, true)
}

func stageDueManagementTLS(origin, path, candidate, current, approved string, publicOnly bool) (bool, error) {
	if !validWOLHex(approved, 64) || approved == current {
		return false, fail("tls_deploy_input")
	}
	digest, err := stageManagementTLS(origin, path, candidate, current, approved, publicOnly, nil, false, nil)
	return digest != "", err
}

// stageVerifiedManagementRenewal accepts the exact authenticated issuer
// result. No incoming private key or predicted next digest is required.
func stageVerifiedManagementRenewal(origin, path, previous string, proof acmeissuer.VerifiedRenewal) (bool, error) {
	return stageVerifiedRenewalWithPredecessor(origin, path, previous, proof, false)
}

func stageVerifiedColdManagementRenewal(origin, path, previous string, proof acmeissuer.VerifiedRenewal) (bool, error) {
	return stageVerifiedRenewalWithPredecessor(origin, path, previous, proof, true)
}

func stageVerifiedRenewalWithPredecessor(origin, path, previous string, proof acmeissuer.VerifiedRenewal, allowExpired bool) (bool, error) {
	result, ok := proof.ReplacementFor(previous)
	if !ok || !validWOLHex(result.Fingerprint, 64) || result.Fingerprint == previous {
		return false, fail("tls_deploy_renewal_receipt")
	}
	return stageConfirmedManagementResult(origin, path, previous, result, allowExpired, nil)
}

func stageRecoveredManagementCertificate(origin, path, previous string, result acmeissuer.Result, stillApproved func([32]byte) bool) error {
	return stageRecoveredManagementCertificateWithClock(origin, path, previous, result, stillApproved, time.Now)
}

func stageRecoveredManagementCertificateWithClock(origin, path, previous string, result acmeissuer.Result, stillApproved func([32]byte) bool, clock func() time.Time) error {
	if stillApproved == nil {
		return fail("tls_deploy_renewal_receipt")
	}
	staged, err := stageConfirmedManagementResultWithClock(origin, path, previous, result, false, managementLivePublication, stillApproved, clock)
	if err != nil {
		if err.Error() == "tls_deploy_durability_unknown" {
			return errACMEStageDurabilityUnknown
		}
		return err
	}
	if !staged {
		return fail("tls_deploy_renewal_not_staged")
	}
	return nil
}

func stageConfirmedManagementResult(origin, path, previous string, result acmeissuer.Result, allowExpired bool, stillApproved func([32]byte) bool) (bool, error) {
	return stageConfirmedManagementResultWithClock(origin, path, previous, result, allowExpired, ordinaryTLSPublication, stillApproved, time.Now)
}

func stageConfirmedManagementResultWithClock(origin, path, previous string, result acmeissuer.Result, allowExpired bool, mode tlsPublicationMode, stillApproved func([32]byte) bool, clock func() time.Time) (bool, error) {
	if !validWOLHex(result.Fingerprint, 64) || result.Fingerprint == previous || len(result.Chain) == 0 {
		return false, fail("tls_deploy_renewal_receipt")
	}
	var public bytes.Buffer
	for _, der := range result.Chain {
		if len(der) == 0 || len(der) > 16<<10 || pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: der}) != nil || public.Len() > 96<<10 {
			return false, fail("tls_deploy_renewal_receipt")
		}
	}
	digest, err := stageManagementTLSWithClock(origin, path, "", previous, result.Fingerprint, true, public.Bytes(), allowExpired, mode, stillApproved, clock)
	return digest != "", err
}

type tlsPublicationMode uint8

const (
	ordinaryTLSPublication tlsPublicationMode = iota
	managementLivePublication
)

func stageManagementTLS(origin, path, candidate, expected, approved string, publicOnly bool, issuedChain []byte, allowExpired bool, stillApproved func([32]byte) bool) (string, error) {
	return stageManagementTLSWithClock(origin, path, candidate, expected, approved, publicOnly, issuedChain, allowExpired, ordinaryTLSPublication, stillApproved, time.Now)
}

func stageManagementTLSWithClock(origin, path, candidate, expected, approved string, publicOnly bool, issuedChain []byte, allowExpired bool, mode tlsPublicationMode, stillApproved func([32]byte) bool, clock func() time.Time) (string, error) {
	if mode != ordinaryTLSPublication && (mode != managementLivePublication || allowExpired ||
		stillApproved == nil || approved == "" || !publicOnly || issuedChain == nil) {
		return "", fail("tls_deploy_input")
	}
	paths := []string{path}
	if issuedChain == nil {
		paths = append(paths, candidate)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return "", fail("tls_deploy_input")
		}
	}
	u, e := managementorigin.Parse(origin)
	if e != nil || path == candidate || len(expected) != 64 || expected != strings.ToLower(expected) {
		return "", fail("tls_deploy_input")
	}
	if _, e = hex.DecodeString(expected); e != nil {
		return "", fail("tls_deploy_input")
	}
	root, e := openLocalPrivateInputRoot(filepath.Dir(path))
	if e != nil {
		return "", fail("tls_deploy_input")
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return "", fail("tls_deploy_input")
	}
	defer dir.Close()
	// Serialize deploy hooks in this owner-private directory; outside writers
	// must stop using direct replacement before opting into this hook.
	if e = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		return "", fail("tls_deploy_locked")
	}
	const cap = 96 << 10
	name := filepath.Base(path)
	active, e := localRead(root, name, cap)
	if e != nil || active == nil {
		return "", fail("tls_deploy_input")
	}
	defer clear(active)
	_, activeKey, current, e := managementTLSMaterial(active, u.Hostname())
	defer clear(activeKey)
	if e != nil {
		return "", fail("tls_deploy_current")
	}
	oldSum := sha256.Sum256(current[0].Raw)
	old := hex.EncodeToString(oldSum[:])
	if approved != "" && old == approved {
		return "", nil // restart or repeated tick, not a new deployment
	}
	if old != expected {
		return "", fail("tls_deploy_stale")
	}
	now := clock()
	anchor, expiry, e := managementTLSChain(current, u.Hostname(), now)
	at := current[0].NotAfter
	for _, cert := range current[1:] {
		if cert.NotAfter.Before(at) {
			at = cert.NotAfter
		}
	}
	cold := allowExpired && issuedChain != nil && approved != ""
	expired := cold && !now.Before(at)
	if e != nil && expired {
		// In this proof-only cold path, the leaf or a required issuer
		// can have expired. Verify the whole old chain at its last
		// valid interval solely to pin the prior issuer and key.
		anchor, expiry, e = managementTLSChain(current, u.Hostname(), at.Add(-time.Second))
	}
	if e != nil {
		return "", fail("tls_deploy_current")
	}
	if approved != "" && !expired {
		window := observedCertificateRenewalWindow(current[0], now)
		if window == nil || window.Status != "due" {
			return "", nil
		}
	}
	raw := issuedChain
	if raw == nil {
		raw, e = readLocalPrivateInput(candidate, cap)
		if e != nil {
			return "", fail("tls_deploy_input")
		}
		defer clear(raw)
	}
	if publicOnly {
		publicChain, parseErr := parsePublicCertificates(raw)
		if parseErr != nil || !bytes.Equal(current[0].RawSubjectPublicKeyInfo, publicChain[0].RawSubjectPublicKeyInfo) {
			return "", fail("tls_deploy_candidate_reuse_key")
		}
		// An ACME certificate response may omit the root. Only an authenticated
		// issuance receipt can inherit the exact trust anchor already pinned by
		// the live input. A supplied terminal certificate is never substituted.
		if issuedChain != nil {
			pinned := current[len(current)-1]
			tail := publicChain[len(publicChain)-1]
			if !bytes.Equal(tail.Raw, pinned.Raw) {
				if len(publicChain) >= 8 || bytes.Equal(tail.RawIssuer, tail.RawSubject) || tail.CheckSignatureFrom(pinned) != nil {
					return "", fail("tls_deploy_chain")
				}
				raw = append(bytes.Clone(raw), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pinned.Raw})...)
			}
		}
		raw, e = json.Marshal(map[string]string{"certificatePEM": string(raw), "privateKeyPEM": string(activeKey)})
		defer clear(raw)
		if e != nil || len(raw) > cap {
			return "", fail("tls_deploy_candidate")
		}
	}
	_, key, next, e := managementTLSMaterial(raw, u.Hostname())
	clear(key)
	if e != nil {
		return "", fail("tls_deploy_candidate")
	}
	sum := sha256.Sum256(next[0].Raw)
	digest := hex.EncodeToString(sum[:])
	if approved != "" && digest != approved {
		return "", fail("tls_deploy_candidate_changed")
	}
	nextAnchor, nextExpiry, e := managementTLSChain(next, u.Hostname(), now)
	if e != nil || nextAnchor != anchor || !nextExpiry.After(expiry) {
		return "", fail("tls_deploy_chain")
	}
	// Use the same key/algorithm and sealed-material admission as the server.
	m, e := initializeManagementTLS(raw, origin, path, now)
	if e != nil {
		return "", fail("tls_deploy_candidate")
	}
	m.Close()

	temporary := ".tls-deploy-" + NewID()
	file, e := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return "", fail("tls_deploy_write")
	}
	defer root.Remove(temporary)
	defer file.Close()
	info, e := file.Stat()
	if e != nil || !localPrivateFile(file, info) {
		return "", fail("tls_deploy_write")
	}
	if _, e = file.Write(raw); e != nil || file.Sync() != nil || file.Close() != nil {
		return "", fail("tls_deploy_write")
	}
	latest, e := localRead(root, name, cap)
	if e != nil || sha256.Sum256(latest) != sha256.Sum256(active) {
		clear(latest)
		return "", fail("tls_deploy_stale")
	}
	clear(latest)
	if stillApproved != nil && !stillApproved(sha256.Sum256(active)) {
		return "", fail("tls_deploy_renewal_approval_changed")
	}
	// Recheck after the final approval and file sync. Only sealed cold
	// recovery can replace an expired predecessor. A clock rollback may
	// have made that chain live again, in which case it must still be due.
	// Manual publication and site handoff keep their separate contracts.
	if mode == managementLivePublication || cold {
		publishAt := clock()
		if !publishAt.Before(nextExpiry) {
			return "", fail("tls_deploy_renewal_window_changed")
		}
		if !cold || publishAt.Before(expiry) {
			window := observedCertificateRenewalWindow(current[0], publishAt)
			if window == nil || window.Status != "due" || !publishAt.Before(expiry) {
				return "", fail("tls_deploy_renewal_window_changed")
			}
		}
		for _, chain := range [][]*x509.Certificate{current, next} {
			for _, cert := range chain {
				if publishAt.Before(cert.NotBefore) {
					return "", fail("tls_deploy_renewal_window_changed")
				}
			}
		}
	}
	if root.Rename(temporary, name) != nil {
		return "", fail("tls_deploy_write")
	}
	if dir.Sync() != nil {
		return "", fail("tls_deploy_durability_unknown")
	}
	return digest, nil
}

func stageAuthorizedColdManagementRenewal(origin, path, previous string, proof acmeissuer.VerifiedRenewal, allowed func([32]byte) bool) (bool, error) {
	result, ok := proof.ReplacementFor(previous)
	if !ok || allowed == nil {
		return false, fail("tls_deploy_renewal_receipt")
	}
	return stageConfirmedManagementResult(origin, path, previous, result, true, allowed)
}

// pinSealedManagementSource closes the gap between a sealed outcome being
// staged and going live. Serialize with the same directory lock as the deploy
// hook, re-read the exact bytes, then hold the lock through activation.
// A newer deployment always wins on disk; never repair it from memory.
func pinSealedManagementSource(path string, digest [32]byte, approved func() bool) func() {
	if approved == nil || !approved() {
		return nil
	}
	root, err := openLocalPrivateInputRoot(filepath.Dir(path))
	if err != nil {
		return nil
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil
	}
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || !approved() {
		dir.Close()
		return nil
	}
	raw, err := localRead(root, filepath.Base(path), 96<<10)
	defer clear(raw)
	if err != nil || raw == nil || sha256.Sum256(raw) != digest {
		dir.Close()
		return nil
	}
	return func() { _ = dir.Close() }
}
