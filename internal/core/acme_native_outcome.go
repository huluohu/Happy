package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"
	"runtime"
	"time"
)

const nativeRenewalOutcomeDenied = "acme_native_renewal_outcome_unavailable"

// NativeACMERenewalOutcome is a read-only report about one approved local
// attempt. Issued confirms a sealed result, not the listener's current leaf.
type NativeACMERenewalOutcome struct {
	State                 string                           `json:"state"`
	OrderKnown            bool                             `json:"orderKnown"`
	AutomaticRetryAllowed bool                             `json:"automaticRetryAllowed"`
	Windows               []NativeACMERenewalWindowOutcome `json:"windows,omitempty"`
}

type NativeACMERenewalWindowOutcome struct {
	Window     int    `json:"window"`
	State      string `json:"state"`
	OrderKnown bool   `json:"orderKnown"`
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
		prior, next, close, e := openNativeResumedRenewalStores(ctx, p)
		if e != nil {
			return denied()
		}
		defer close()
		st, e := a.rollingState(ctx, prior, next, p.Intent.Names[0])
		if e != nil {
			return denied()
		}
		one, e := rollingWindowOutcome(ctx, st.first, 1)
		if e != nil {
			return denied()
		}
		two := NativeACMERenewalWindowOutcome{Window: 2, State: "waiting-for-predecessor"}
		if st.second != nil {
			two, e = rollingWindowOutcome(ctx, st.second, 2)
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
		return NativeACMERenewalOutcome{State: last.State, OrderKnown: last.OrderKnown, Windows: []NativeACMERenewalWindowOutcome{one, two}}, nil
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
	prior, next, close, err := openNativeResumedRenewalStores(ctx, p)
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
			if _, err := restoreNativeResumedACMEProof(ctx, prior, next, p.Intent.Names[0], p.Approval, auth); err != nil {
				return denied()
			}
			out.State = "issued"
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

func rollingWindowOutcome(ctx context.Context, j *acmeRestartRenewalJournal, window int) (NativeACMERenewalWindowOutcome, error) {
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
		out.State = "issued"
	case "intent", "order-observed", "finalize-intent", "unknown":
		out.State = "order-outcome-unknown"
	default:
		return out, fail(nativeRenewalOutcomeDenied)
	}
	return out, nil
}
