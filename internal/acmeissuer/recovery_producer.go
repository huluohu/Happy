package acmeissuer

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
)

type RecoveryOriginAuthority interface {
	CheckRecoveryOrigin(context.Context, RecoveryOrigin) error
}
type recordedOperation struct {
	origin    RecoveryOrigin
	store     RecoveryStore
	authority RecoveryOriginAuthority
	recorder  *RecoveryRecorder
}

// IssueRecorded is opt-in new-operation history, not an adapter for old records.
// This first version requires a fresh account registration; cached-account and
// renewal history need their own authenticated predecessor contract.
func (c *Controller) IssueRecorded(ctx context.Context, r Request, o RecoveryOrigin, s RecoveryStore, a RecoveryOriginAuthority) (Result, error) {
	if ctx == nil || s == nil || a == nil {
		return Result{}, ErrDenied
	}
	raw, _ := json.Marshal(o)
	o, e := decodeRecoveryOrigin(raw)
	if e != nil {
		return Result{}, e
	}
	tp, ip, e := recoveryTrust(o)
	if e != nil || !tp.Equal(c.o.TransportRoots) || !ip.Equal(c.o.IssuerRoots) {
		return Result{}, ErrDenied
	}
	return c.issue(ctx, r, &recordedOperation{origin: o, store: s, authority: a}, false)
}
func (p *recordedOperation) check(ctx context.Context, intent Intent) error {
	if !reflect.DeepEqual(p.origin.Intent, intent) {
		return ErrDenied
	}
	raw, _ := json.Marshal(p.origin)
	var copy RecoveryOrigin
	_ = json.Unmarshal(raw, &copy)
	if p.authority.CheckRecoveryOrigin(ctx, copy) != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
func (p *recordedOperation) before(ctx context.Context, role string) error {
	phase := ""
	switch role {
	case "account-create":
		phase = "account-intent"
	case "order-create":
		phase = "order-intent"
	case "challenge":
		phase = "challenge-intent"
	case "finalize":
		phase = "finalize-intent"
	}
	if phase == "" {
		return nil
	}
	return p.recorder.Checkpoint(ctx, RecoveryCheckpoint{Phase: phase})
}
func (p *recordedOperation) observed(ctx context.Context, role string, g *guardedTransport, res *http.Response) error {
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	s := RecoveryCheckpoint{}
	switch role {
	case "directory":
		if g.roles[p.origin.NonceURL] != "nonce" {
			return ErrDenied
		}
		return nil
	case "account-create":
		s.Phase = "account-observed"
		s.KID = res.Header.Get("Location")
	case "order-create":
		s.Phase = "order-observed"
		s.OrderURL = g.orderURL
		s.FinalizeURL = g.finalizeURL
		s.AuthURLs = append([]string(nil), g.authURLs...)
	case "challenge":
		s.Phase = "challenge-observed"
	default:
		return nil
	}
	return p.recorder.Checkpoint(ctx, s)
}
