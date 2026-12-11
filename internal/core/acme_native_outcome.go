package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"runtime"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

const nativeRenewalOutcomeDenied = "acme_native_renewal_outcome_unavailable"

// NativeACMERenewalOutcome is a read-only report about one approved local
// attempt. Issued confirms a sealed result, not the listener's current leaf.
type NativeACMERenewalOutcome struct {
	State                 string                           `json:"state"`
	OrderKnown            bool                             `json:"orderKnown"`
	AutomaticRetryAllowed bool                             `json:"automaticRetryAllowed"`
	LeafSHA256            string                           `json:"leafSHA256,omitempty"`
	Windows               []NativeACMERenewalWindowOutcome `json:"windows,omitempty"`
}

type NativeACMERenewalWindowOutcome struct {
	Window     int    `json:"window"`
	State      string `json:"state"`
	OrderKnown bool   `json:"orderKnown"`
	LeafSHA256 string `json:"leafSHA256,omitempty"`
}

// InspectNativeACMERenewalOutcome reads the two sealed stores and pinned
// owner-private policy, without constructing a signer, writer or CA client.
func InspectNativeACMERenewalOutcome(ctx context.Context, path string) (NativeACMERenewalOutcome, error) {
	denied := func() (NativeACMERenewalOutcome, error) {
		return NativeACMERenewalOutcome{}, fail(nativeRenewalOutcomeDenied)
	}
	if runtime.GOOS != "linux" || ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return denied()
	}
	raw, err := readLocalPrivateInput(path, nativeACMERecoveryLimit)
	defer clear(raw)
	if err != nil {
		return denied()
	}
	if nativeACMERecoveryVersion(raw) == 3 {
		p, second, ok := decodeNativeAutoRenewalPolicy(raw, time.Now())
		if !ok || second == "" {
			return denied()
		}
		i, e := json.Marshal(p.Intent)
		if e != nil {
			return denied()
		}
		a := NativeAutoACMERenewal{policy: p, secondID: second, authority: nativeACMERecoveryApproval{
			path: path, binding: sha256.Sum256(raw), intent: i, expires: p.ExpiresAt,
		}}
		prior, next, close, e := openNativeResumedRenewalOutcomeStores(ctx, p)
		if e != nil {
			return denied()
		}
		defer close()
		st, e := a.rollingState(ctx, prior, next, p.Intent.Names[0])
		if e != nil {
			return denied()
		}
		one, e := rollingWindowOutcome(ctx, st.first, 1, st.firstProof, p.Approval.PreviousFingerprint)
		if e != nil {
			return denied()
		}
		two := NativeACMERenewalWindowOutcome{Window: 2, State: "waiting-for-predecessor"}
		if st.second != nil {
			two, e = rollingWindowOutcome(ctx, st.second, 2, st.secondProof, st.secondApproval.PreviousFingerprint)
			if e != nil {
				return denied()
			}
		}
		last := one
		if st.second != nil {
			last = two
		}
		if a.authority.Check(ctx, p.Intent) != nil {
			return denied()
		}
		return NativeACMERenewalOutcome{
			State: last.State, OrderKnown: last.OrderKnown, LeafSHA256: last.LeafSHA256,
			Windows: []NativeACMERenewalWindowOutcome{one, two},
		}, nil
	}
	p, ok := decodeNativeResumedACMERecovery(raw, time.Now())
	if !ok {
		return denied()
	}
	intent, err := json.Marshal(p.Intent)
	if err != nil {
		return denied()
	}
	auth := nativeACMERecoveryApproval{path: path, binding: sha256.Sum256(raw), intent: intent, expires: p.ExpiresAt}
	if auth.Check(ctx, p.Intent) != nil {
		return denied()
	}
	prior, next, close, err := openNativeResumedRenewalOutcomeStores(ctx, p)
	if err != nil {
		return denied()
	}
	defer close()
	j, err := openRestartACMERenewalJournal(ctx, prior, next, p.Approval)
	if err != nil || j.seal.IntentSHA256 != acmeVaultHash(intent) {
		return denied()
	}
	view := acmeRestartHistoryView{prior: prior, seal: j.seal, host: p.Intent.Names[0]}
	if history, _, err := view.snapshot(ctx); err != nil {
		return denied()
	} else {
		clear(history)
	}
	rows, err := j.Load(ctx)
	if err != nil {
		return denied()
	}
	out := NativeACMERenewalOutcome{State: "not-started"}
	if len(rows) != 0 {
		for _, row := range rows {
			if row.Phase == "order-observed" && row.OrderBinding != "" {
				out.OrderKnown = true
			}
		}
		switch rows[len(rows)-1].Phase {
		case "failed":
			out.State = "stopped-before-order"
		case "issued":
			proof, err := restoreNativeResumedACMEProof(ctx, prior, next, p.Intent.Names[0], p.Approval, auth)
			if err != nil {
				return denied()
			}
			result, ok := proof.ReplacementFor(p.Approval.PreviousFingerprint)
			if !ok {
				return denied()
			}
			out.State, out.LeafSHA256 = "issued", result.Fingerprint
		case "intent", "order-observed", "finalize-intent", "unknown":
			out.State = "order-outcome-unknown"
		default:
			return denied()
		}
	}
	if auth.Check(ctx, p.Intent) != nil {
		return denied()
	}
	return out, nil
}

func rollingWindowOutcome(ctx context.Context, j *acmeRestartRenewalJournal, window int, proof acmeissuer.VerifiedRenewal, previous string) (NativeACMERenewalWindowOutcome, error) {
	out := NativeACMERenewalWindowOutcome{Window: window, State: "not-started"}
	rows, e := j.Load(ctx)
	if e != nil {
		return out, e
	}
	for _, r := range rows {
		if r.Phase == "order-observed" && r.OrderBinding != "" {
			out.OrderKnown = true
		}
	}
	if len(rows) == 0 {
		return out, nil
	}
	switch rows[len(rows)-1].Phase {
	case "failed":
		out.State = "stopped-before-order"
	case "issued":
		// A retired predecessor still has historical evidence; a digest here
		// describes the sealed window, not eligibility for installation.
		result, ok := proof.LinkFor(previous)
		if !ok {
			return out, fail(nativeRenewalOutcomeDenied)
		}
		out.State, out.LeafSHA256 = "issued", result.Fingerprint
	case "intent", "order-observed", "finalize-intent", "unknown":
		out.State = "order-outcome-unknown"
	default:
		return out, fail(nativeRenewalOutcomeDenied)
	}
	return out, nil
}
