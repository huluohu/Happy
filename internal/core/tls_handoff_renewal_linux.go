//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"happy.local/happy/internal/acmeissuer"
	"happy.local/happy/internal/managementorigin"
)

func validHandoffProfile(p handoffProfile) bool {
	switch p.Version {
	case 1:
		return frontendHex(p.Next, 32) && p.Grant == "" && p.Expires == "" && p.Label == ""
	case 2, 3:
		expires, err := time.Parse(time.RFC3339, p.Expires)
		return p.Next == "" && frontendHex(p.Grant, 32) && validHandoffLabel(p.Label) &&
			err == nil && expires.Format(time.RFC3339) == p.Expires && !expires.After(time.Now().Add(31*24*time.Hour))
	default:
		return false
	}
}

func validHandoffLabel(label string) bool {
	if label == "" || utf8.RuneCountInString(label) > 48 || strings.TrimSpace(label) != label {
		return false
	}
	for _, c := range label {
		if !(unicode.IsLetter(c) || unicode.IsDigit(c) || c == ' ' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *handoffScope) wirePath() string {
	if s.cfg.Version == 3 {
		return "/v3/public-certificate"
	}
	if s.cfg.Version == 2 {
		return "/v2/public-certificate"
	}
	return handoffPath
}

func (s *handoffScope) grantCurrent() bool {
	expires, err := time.Parse(time.RFC3339, s.cfg.Expires)
	return err == nil && time.Now().Before(expires) && s.current()
}

// Successive renewals are separately fenced. A second request may only
// refer to the leaf accepted by the first receipt of this exact enrollment.
func (s *handoffScope) handlePublicRenewal(w http.ResponseWriter, r *http.Request, guard *os.File) {
	if s.cfg.Version == 2 {
		s.handlePublicChain(w, r, guard)
		return
	}
	before, after, generation := r.Header.Get("Happy-Previous-Leaf"), r.Header.Get("Happy-Leaf"), r.Header.Get("Happy-Renewal-Generation")
	if len(r.Header.Values("Happy-Previous-Leaf")) != 1 || len(r.Header.Values("Happy-Leaf")) != 1 ||
		len(r.Header.Values("Happy-Renewal-Generation")) != 1 || len(r.Header.Values("Happy-Renewal-Grant")) != 1 ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Happy-Renewal-Grant")), []byte(s.cfg.Grant)) != 1 ||
		!frontendHex(before, 32) || !frontendHex(after, 32) || before == after || after == s.cfg.PeerFingerprint {
		w.WriteHeader(http.StatusConflict)
		return
	}
	scope := *s
	switch generation {
	case "1":
		if before != s.cfg.Previous {
			w.WriteHeader(http.StatusConflict)
			return
		}
		scope.generation = 1
		second := scope
		second.generation = 2
		// A surviving second record cannot authorize a missing first.
		first, firstErr := scope.record()
		final, finalErr := second.record()
		if firstErr != nil || finalErr != nil || final.After != "" && (first.Before != before || final.Before != first.After) {
			w.WriteHeader(http.StatusConflict)
			return
		}
	case "2":
		first, err := s.record()
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if before == s.cfg.Previous || after == s.cfg.Previous || before != first.After || first.Before != s.cfg.Previous {
			if r.Method == "GET" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
				handoffJSON(w, handoffReceipt{before, after, "predecessor-unconfirmed"})
			} else {
				w.WriteHeader(http.StatusConflict)
			}
			return
		}
		scope.generation, scope.cfg.Previous = 2, before
	default:
		w.WriteHeader(http.StatusConflict)
		return
	}
	scope.handlePublicChain(w, r, guard)
}

// Preflight must use the receiving host's clock. The two local clocks can
// cross the same certificate's renewal window at different instants.
func (s *handoffScope) publicRenewalWindow() string {
	raw, err := readLocalPrivateInput(s.cfg.SiteInput, handoffLimit)
	defer clear(raw)
	if err != nil {
		return "unconfirmed"
	}
	u, _ := managementorigin.Parse(s.cfg.SiteOrigin)
	_, key, chain, err := managementTLSMaterial(raw, u.Hostname())
	defer clear(key)
	if err != nil || len(chain) == 0 || handoffCertSum(chain[0].Raw) != s.cfg.Previous {
		return "unconfirmed"
	}
	window := observedCertificateRenewalWindow(chain[0], time.Now())
	if window == nil {
		return "unconfirmed"
	}
	switch window.Status {
	case "due":
		return "ready"
	case "upcoming":
		return "awaiting-window"
	default:
		return "unconfirmed"
	}
}

// The receiving service keeps its pre-enrolled key. This endpoint can never
// read a private key from the wire; it admits only a public PEM chain and one
// successor per exact confirmed predecessor.
func (s *handoffScope) handlePublicChain(w http.ResponseWriter, r *http.Request, guard *os.File) {
	next := r.Header.Get("Happy-Leaf")
	if len(r.Header.Values("Happy-Leaf")) != 1 || !frontendHex(next, 32) || next == s.cfg.Previous || next == s.cfg.PeerFingerprint ||
		len(r.Header.Values("Happy-Renewal-Grant")) != 1 || subtle.ConstantTimeCompare([]byte(r.Header.Get("Happy-Renewal-Grant")), []byte(s.cfg.Grant)) != 1 {
		w.WriteHeader(http.StatusConflict)
		return
	}
	receipt := handoffReceipt{s.cfg.Previous, next, "unconfirmed"}
	floor, err := s.record()
	ready, re := s.ready(r.Context())
	if floor.After != "" && floor.Before != s.cfg.Previous {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if r.Method == "GET" && r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		if err == nil && floor.Before == s.cfg.Previous && floor.After == next && s.confirmService(r.Context(), next) == nil {
			receipt.Phase = "live-confirmed"
		} else if err == nil && re == nil && floor.After == "" && ready && s.grantCurrent() {
			receipt.Phase = s.publicRenewalWindow()
		} else if s.generation == 2 && err == nil && floor.After == "" && !ready {
			receipt.Phase = "predecessor-unconfirmed"
			// This scope was opened only after matching the first receipt.
			// The file can already have B while its HTTPS listener is
			// finishing a legitimate reload. Wait for fresh TLS, not disk.
			if leaf, disk := s.fromDisk(); disk == nil && leaf == s.cfg.Previous {
				receipt.Phase = "awaiting-predecessor"
			}
		}
		handoffJSON(w, receipt)
		return
	}
	if err != nil || re != nil || floor.After != "" || !ready || !s.grantCurrent() ||
		r.Method != "POST" || r.ContentLength <= 0 || r.ContentLength > handoffLimit ||
		r.Header.Get("Content-Type") != "application/pem-certificate-chain" || r.Header.Get("Content-Encoding") != "" || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusConflict)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, handoffLimit))
	defer clear(raw)
	if err != nil || int64(len(raw)) != r.ContentLength || r.Context().Err() != nil || !s.grantCurrent() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	chain, err := parsePublicCertificates(raw)
	currentRaw, read := readLocalPrivateInput(s.cfg.SiteInput, handoffLimit)
	defer clear(currentRaw)
	u, _ := managementorigin.Parse(s.cfg.SiteOrigin)
	_, key, current, parse := managementTLSMaterial(currentRaw, u.Hostname())
	clear(key)
	if err != nil || read != nil || parse != nil || len(chain) == 0 || len(current) == 0 ||
		handoffCertSum(chain[0].Raw) != next || handoffCertSum(current[0].Raw) != s.cfg.Previous ||
		!bytes.Equal(chain[0].RawSubjectPublicKeyInfo, current[0].RawSubjectPublicKeyInfo) ||
		bytes.Equal(chain[0].RawSubjectPublicKeyInfo, s.transportSPKI) ||
		!sameRenewalAuthority(chain[0].DNSNames, current[0].DNSNames) ||
		len(chain[0].IPAddresses) != 0 || len(current[0].IPAddresses) != 0 ||
		len(chain[0].URIs)+len(chain[0].EmailAddresses)+len(current[0].URIs)+len(current[0].EmailAddresses) != 0 {
		receipt.Phase = "rejected"
		handoffJSON(w, receipt)
		return
	}
	observed := sha256.Sum256(currentRaw)
	// Each handler has the same locked immutable enrollment; use a
	// request-local copy so no subsequent status can inherit the candidate.
	scoped := *s
	scoped.cfg.Next = next
	recording := false
	digest, deploy := stageManagementTLS(s.cfg.SiteOrigin, s.cfg.SiteInput, "", s.cfg.Previous, next, true, raw, false, func(input [32]byte) bool {
		if input != observed || r.Context().Err() != nil || !s.grantCurrent() {
			return false
		}
		recording = true
		return scoped.store(guard) == nil
	})
	switch {
	case deploy == nil && digest == next:
		if scoped.activatePublic == nil || scoped.activatePublic(next) == nil {
			receipt.Phase = "staged"
		}
	case !recording:
		receipt.Phase = "rejected"
	}
	handoffJSON(w, receipt)
}

func sameRenewalAuthority(a, b []string) bool {
	return len(a) > 0 && slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

type enrolledRenewalHandoff struct {
	path, label, target, previous string
	digest                        [32]byte
	rolling, catchUp              bool
	peerCurrent                   func(string) bool
}

func pinRenewalHandoff(path, previous, host string, rolling bool, forbidden func(string) bool) (*enrolledRenewalHandoff, error) {
	return readRenewalHandoff(path, previous, host, rolling, forbidden, true)
}

func readRenewalHandoff(path, previous, host string, rolling bool, forbidden func(string) bool, liveIdentity bool) (*enrolledRenewalHandoff, error) {
	s, err := readHandoff(path, false, liveIdentity)
	if err != nil {
		return nil, err
	}
	defer s.guard.Close()
	u, _ := managementorigin.Parse(s.cfg.SiteOrigin)
	if s.cfg.Version < 2 || (s.cfg.Version == 3) != rolling || s.cfg.Previous != previous || u.Hostname() != host || forbidden(s.cfg.Bind) ||
		pathsOverlapForACMEMapping(s.cfg.GuardDirectory, path) ||
		pathsOverlapForACMEMapping(s.cfg.GuardDirectory, s.cfg.Transport) ||
		pathsOverlapForACMEMapping(s.cfg.GuardDirectory, s.cfg.PeerCA) {
		return nil, fail("frontend_acme_handoff_invalid")
	}
	return &enrolledRenewalHandoff{path: path, label: s.cfg.Label, target: u.Hostname(), previous: previous, digest: s.digest, rolling: rolling}, nil
}

func (h *enrolledRenewalHandoff) current() bool {
	raw, err := readLocalPrivateInput(h.path, 16<<10)
	defer clear(raw)
	return err == nil && sha256.Sum256(raw) == h.digest
}

// A new proof can register a pending activation. A nil proof may use only
// a durable pending admission, never an absent record or a spent attempt.
func (h *enrolledRenewalHandoff) run(ctx context.Context, m *ManagementTLS, before string, previousExpiry time.Time, proof *acmeissuer.VerifiedRenewal, allowed, currentGrant func() bool) string {
	if h == nil || ctx.Err() != nil || !allowed() {
		return "unconfirmed"
	}
	s, err := readHandoff(h.path, false, !h.catchUp)
	if err != nil {
		return "unconfirmed"
	}
	defer s.guard.Close()
	s.peerCurrent = h.peerCurrent
	if s.digest != h.digest || s.cfg.Version < 2 || (s.cfg.Version == 3) != h.rolling || !allowed() || !h.catchUp && s.peerCurrent != nil && !s.peerCurrent(s.cfg.Bind) {
		return "unconfirmed"
	}
	dir, err := s.lock()
	if err != nil {
		return "unconfirmed"
	}
	defer dir.Close()
	m.mu.RLock()
	active, activeExpiry := hex.EncodeToString(m.leaf[:]), m.expiry
	m.mu.RUnlock()
	journal, err := s.record()
	if err != nil || journal.After != "" && journal.Before != h.previous {
		return "unconfirmed"
	}
	var pending handoffRecord
	if h.catchUp {
		pending, err = s.pendingRecord()
		if err != nil || pending.After != "" && pending.Before != h.previous {
			return "catch-up-blocked"
		}
	}
	if h.rolling {
		s.generation = 1
		second := *s
		second.generation = 2
		later, err := second.record()
		if err != nil || later.After != "" && (journal.After == "" || later.Before != journal.After) {
			return "unconfirmed"
		}
		var nextPending handoffRecord
		if h.catchUp {
			nextPending, err = second.pendingRecord()
			if err != nil || nextPending.After != "" && (journal.After == "" || nextPending.Before != journal.After) {
				return "catch-up-blocked"
			}
		}
		switch {
		case proof != nil && before != h.previous:
			if journal.After == "" || journal.After != before {
				if pending.After != "" || nextPending.After != "" {
					return "catch-up-blocked"
				}
				return "predecessor-unconfirmed"
			}
			s.generation, s.cfg.Previous, journal, pending = 2, before, later, nextPending
		case proof == nil && active != h.previous && active != journal.After && (pending.After == "" || active != pending.After):
			if later.After == "" && nextPending.After == "" {
				if pending.After != "" {
					return "catch-up-blocked"
				}
				return "predecessor-unconfirmed"
			}
			s.generation, s.cfg.Previous, journal, pending = 2, journal.After, later, nextPending
		}
	}
	if proof != nil && before != s.cfg.Previous {
		return "refused"
	}
	client, closeClient := s.client()
	defer closeClient()
	unknown := "unconfirmed"
	if h.catchUp {
		unknown = "dispatch-unknown"
	}
	if journal.After != "" {
		if proof == nil && active != journal.After {
			return "unconfirmed"
		}
		s.cfg.Next = journal.After
		got, err := s.request(ctx, client, nil)
		if err == nil && got.Phase == "live-confirmed" {
			return "live"
		}
		return unknown
	}
	if proof == nil && pending.After == "" {
		if active != s.cfg.Previous {
			return "unconfirmed"
		}
		return "pending"
	}
	expired := func() string {
		if s.closeExpiredPending(dir, pending) != nil {
			return "catch-up-blocked"
		}
		return "catch-up-expired"
	}
	var chain [][]byte
	if proof != nil {
		result, ok := proof.ReplacementFor(s.cfg.Previous)
		if !ok || !frontendHex(result.Fingerprint, 32) || result.Fingerprint == s.cfg.Previous || result.Fingerprint == h.previous || result.Fingerprint != active {
			return "refused"
		}
		s.cfg.Next, chain = result.Fingerprint, result.Chain
		if ConfirmLoopbackManagementTLS(ctx, m.origin, m.source, s.cfg.Next) != nil {
			return "unconfirmed"
		}
		if h.catchUp {
			permit, _ := time.Parse(time.RFC3339, s.cfg.Expires)
			if pending.After != "" && pending.After != s.cfg.Next || s.storePending(dir, catchUpDeadline(previousExpiry, activeExpiry, permit)) != nil {
				return "catch-up-blocked"
			}
			pending, err = s.pendingRecord()
			if err != nil || pending.After != s.cfg.Next {
				return "catch-up-blocked"
			}
		}
	} else {
		s.cfg.Next = pending.After
		if active != pending.After {
			return "catch-up-blocked"
		}
		if _, ok := readCatchUpDeadline(pending.Until); !ok {
			return "catch-up-blocked"
		}
		if pending.Closed || !catchUpOpenAt(pending.Until, time.Now()) {
			return expired()
		}
		chain, err = liveHandoffChain(ctx, m, pending.After)
		if err != nil {
			return "catch-up-blocked"
		}
	}
	cutoffReached := func() bool { return h.catchUp && (pending.Closed || !catchUpOpenAt(pending.Until, time.Now())) }
	maySend := func() bool {
		return allowed() && s.grantCurrent() && (!h.catchUp || currentGrant() && !cutoffReached())
	}
	if cutoffReached() {
		return expired()
	}
	if !maySend() {
		if h.catchUp {
			return "catch-up-blocked"
		}
		return "refused"
	}
	var public bytes.Buffer
	for _, der := range chain {
		if len(der) == 0 || len(der) > 16<<10 || pem.Encode(&public, &pem.Block{Type: "CERTIFICATE", Bytes: der}) != nil || public.Len() > handoffLimit {
			return "refused"
		}
	}
	// Wait on read-only readiness before recording the one permitted POST.
	// A slow or unavailable receiver cannot turn this into a retry after dispatch.
	readiness, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ready, err := s.request(readiness, client, nil)
	for err == nil && (ready.Phase == "awaiting-window" || ready.Phase == "awaiting-predecessor") && maySend() {
		if err = waitNativeACMESchedule(readiness, 200*time.Millisecond); err == nil {
			ready, err = s.request(readiness, client, nil)
		}
	}
	if h.catchUp && (err != nil || ready.Phase != "ready" || !maySend()) {
		if cutoffReached() {
			return expired()
		}
		if !maySend() || err == nil && ready.Phase != "awaiting-window" && ready.Phase != "awaiting-predecessor" {
			return "catch-up-blocked"
		}
		return "waiting-link"
	}
	if err == nil && ready.Phase == "predecessor-unconfirmed" && s.generation == 2 {
		return "predecessor-unconfirmed"
	}
	if err != nil || ready.Phase != "ready" || !maySend() {
		return "refused"
	}
	if h.catchUp {
		err = s.spendPending(dir)
	} else {
		err = s.store(dir)
	}
	if err != nil || !maySend() {
		return unknown
	}
	resultReceipt, err := s.request(ctx, client, public.Bytes())
	if err != nil || resultReceipt.Phase != "staged" {
		return unknown
	}
	// A short bounded verification poll never issues another POST.
	for attempts := 0; attempts < 4; attempts++ {
		if !allowed() {
			break
		}
		receipt, err := s.request(ctx, client, nil)
		if err == nil && receipt.Phase == "live-confirmed" {
			return "live"
		}
		if waitNativeACMESchedule(ctx, 250*time.Millisecond) != nil {
			break
		}
	}
	return unknown
}
