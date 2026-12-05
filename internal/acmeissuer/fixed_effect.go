package acmeissuer

import (
	"context"
	"net/url"
	"reflect"
	"strings"
)

// These types carry no key, signer, callback, or authority-minting capability.
// A fixed runner constructs its own concrete gate; legacy callers may omit it.
type EffectKind uint8

const (
	EffectDispatch EffectKind = iota + 1
	EffectChallenge
	EffectCSR
)

type Effect struct {
	Kind              EffectKind
	Intent            Intent
	Role, Method, URL string
}
type EffectLease interface {
	Context() context.Context
	Release()
}
type EffectGate interface {
	Acquire(context.Context, Effect) (EffectLease, error)
}

func nilEffectValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Func, reflect.Slice, reflect.Chan:
		return r.IsNil()
	}
	return false
}
func effectValid(e Effect) bool {
	if e.Intent.ID == "" || len(e.Intent.Names) == 0 {
		return false
	}
	switch e.Kind {
	case EffectCSR:
		return e.Role == "csr" && e.Method == "" && e.URL == ""
	case EffectChallenge:
		u, err := url.Parse(e.URL)
		return err == nil && e.Role == "http-01" && e.Method == "GET" && u.Scheme == "http" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.RawPath == "" && strings.HasPrefix(u.Path, "/.well-known/acme-challenge/") && challengeTokenValid(strings.TrimPrefix(u.Path, "/.well-known/acme-challenge/"))
	case EffectDispatch:
		u, err := url.Parse(e.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
			return false
		}
		switch e.Role {
		case "directory":
			return e.Method == "GET"
		case "nonce":
			return e.Method == "HEAD"
		case "account-create", "order-create", "order", "authorization", "challenge", "finalize", "certificate":
			return e.Method == "POST"
		}
	}
	return false
}
func acquireEffect(ctx context.Context, gate EffectGate, e Effect) (EffectLease, error) {
	if gate == nil {
		return nil, nil
	} // Legacy compatibility, never an admitted no-op lease.
	if nilEffectValue(gate) || nilEffectValue(ctx) || ctx.Err() != nil || !effectValid(e) {
		return nil, ErrDenied
	}
	e.Intent.Names = append([]string(nil), e.Intent.Names...)
	lease, err := gate.Acquire(ctx, e)
	if err != nil {
		if !nilEffectValue(lease) {
			lease.Release()
		}
		return nil, ErrDenied
	}
	if nilEffectValue(lease) {
		return nil, ErrDenied
	}
	linked := lease.Context()
	if nilEffectValue(linked) || linked.Err() != nil || ctx.Err() != nil {
		lease.Release()
		return nil, ErrDenied
	}
	return lease, nil
}
