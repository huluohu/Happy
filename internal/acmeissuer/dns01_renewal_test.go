package acmeissuer

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestOwnedDNS01RenewalReceiptAndDispatchBoundary(t *testing.T) {
	ctx := context.Background()
	d := newWireDNSFixture(t, "owned.test")
	b := NewBroker()
	f := fixture(t, b)
	f.mu.Lock()
	f.dns01, f.distinctOrders, f.firstLifetime = d, true, 83*time.Second
	f.mu.Unlock()
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	cap, e := NewOwnedDNS01(d.profile)
	if e != nil {
		t.Fatal(e)
	}
	o.DNS01 = cap
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	req := Request{ID: "owned-original", Binding: Binding{Owner: "owner", Session: "plan", Revision: 1}, Names: []string{d.name}, LeafKey: key(t)}
	prior, e := c.Issue(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	account := c.OwnedDNS01AccountURL()
	c.Close()
	if account != f.url("account/1") {
		t.Fatal("did not preserve the authenticated account reference")
	}
	req.ID, req.PreviousFingerprint = "owned-next", prior.Fingerprint
	var j memoryJournal
	o.Broker, o.Journal = NewBroker(), &j
	intent, e := OwnedDNS01RenewalIntent(o, req, account, "")
	if e != nil {
		t.Fatal(e)
	}
	o.Authority = &allowAuthority{inspect: func(i Intent) bool {
		return i.DNS01Binding == cap.Binding() && i.DNS01AccountURL == account &&
			i.LeafSPKI == intent.LeafSPKI && i.AccountSPKI == intent.AccountSPKI &&
			i.ID == intent.ID && i.PreviousFingerprint == prior.Fingerprint && i.Purpose == "renew"
	}}
	for _, wrong := range []string{f.url("directory"), account + "?", "https://outside.test:18443/acme/account/1"} {
		if _, e = NewOwnedDNS01Renewal(o, req, prior.Chain, wrong, ""); !errors.Is(e, ErrDenied) {
			t.Fatal("wrong account admitted", e)
		}
	}
	reqWrong := req
	reqWrong.LeafKey = key(t)
	if _, e = NewOwnedDNS01Renewal(o, reqWrong, prior.Chain, account, ""); !errors.Is(e, ErrDenied) {
		t.Fatal("unrelated key admitted", e)
	}
	renew, e := NewOwnedDNS01Renewal(o, req, prior.Chain, account, "")
	if e != nil {
		t.Fatal(e)
	}
	defer renew.Close()
	if _, e = renew.Issue(ctx, req); !errors.Is(e, ErrDenied) || j.saves != 0 {
		t.Fatal("fresh issue bypassed the renewal entry point", e)
	}
	updated, e := renew.RenewVerifiedWhenDue(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	result, ok := updated.ReplacementFor(prior.Fingerprint)
	if !ok || result.Fingerprint == prior.Fingerprint {
		t.Fatal("verified replacement missing")
	}
	known, e := RestoreOwnedDNS01Renewal(ctx, &j, o.Authority, intent, f.issuerRoots)
	got, ok := known.ReplacementFor(prior.Fingerprint)
	if e != nil || !ok || got.Fingerprint != result.Fingerprint {
		t.Fatal("could not restore the exact known terminal outcome", e)
	}
	if p, e := RestoreVerifiedRenewal(ctx, ownedDNS01TerminalReader{j.records[0], j.records[5]}, o.Authority, intent, f.issuerRoots); !errors.Is(e, ErrDenied) || p.previous != "" {
		t.Fatal("HTTP-01 restoration accepted a DNS-01 receipt")
	}
	for _, mutate := range []func([]Record) []Record{
		func(r []Record) []Record { return r[:5] },
		func(r []Record) []Record { r[2].DNS01Value = "different"; return r },
		func(r []Record) []Record { r[5].OrderURL = account; return r },
		func(r []Record) []Record { r[1].Phase = "unknown"; return r },
		func(r []Record) []Record { r[5].Fingerprint = prior.Fingerprint; return r },
		func(r []Record) []Record { r[0].ID = "unrelated-intent"; return r },
		func(r []Record) []Record { r[5].RenewalChain = "[]"; return r },
	} {
		if p, e := RestoreOwnedDNS01Renewal(ctx, ownedDNS01TerminalReader(mutate(slices.Clone(j.records))), o.Authority, intent, f.issuerRoots); e == nil || p.previous != "" {
			t.Fatal("mutated DNS renewal record was restored")
		}
	}
	o.Broker = NewBroker()
	if _, e = NewOwnedDNS01Renewal(o, req, prior.Chain, account, ""); !errors.Is(e, ErrUnknown) {
		t.Fatal("nonempty journal allowed another order", e)
	}
	f.mu.Lock()
	orders := f.orders
	f.mu.Unlock()
	if orders != 2 {
		t.Fatal("unexpected order count", orders)
	}
}
