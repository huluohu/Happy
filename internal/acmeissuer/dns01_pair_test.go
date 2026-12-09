package acmeissuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"
)

func (f *protocolFixture) requestedCertificateNames() []string {
	if f.dnsPair {
		return []string{"*." + f.certName(), f.certName()}
	}
	return []string{f.certName()}
}

// serveOwnedPair runs after full JWS/account/nonce verification in the local
// test CA. Its actual DNS check is performed through the authoritative socket.
func (f *protocolFixture) serveOwnedPair(w http.ResponseWriter, r *http.Request, pub *ecdsa.PublicKey, write func(any)) bool {
	tail := fmt.Sprintf("/%d", f.orders)
	slot, subject, auth := 0, "", false
	switch r.URL.Path {
	case "/acme/authz-base" + tail:
		subject, auth = "base", true
	case "/acme/authz-wild" + tail:
		slot, subject, auth = 1, "wild", true
	case "/acme/challenge-base" + tail:
		subject = "base"
	case "/acme/challenge-wild" + tail:
		slot, subject = 1, "wild"
	default:
		return false
	}
	var mode string
	if f.dnsPairModeAt == f.orders {
		mode = f.dnsPairMode
	}
	name, wild, tokenID := f.certName(), slot == 1, subject
	if mode == "duplicate-claim" && slot == 1 {
		wild = false
	}
	if mode == "foreign-claim" && slot == 1 {
		name = "other.test"
	}
	if mode == "duplicate-proof" {
		tokenID = "shared"
	}
	if mode == "claim-changed" && f.dnsPairProof[slot] {
		wild = !wild
	}
	path := f.url(fmt.Sprintf("challenge-%s/%d", subject, f.orders))
	token := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("owned-pair-%s-proof-%d", tokenID, f.orders)))
	challenge := map[string]string{"type": "dns-01", "url": path, "token": token, "status": "pending"}
	if auth {
		status := "pending"
		if f.dnsPairProof[slot] {
			status, challenge["status"] = "valid", "valid"
		}
		v := map[string]any{"status": status, "identifier": map[string]string{"type": "dns", "value": name},
			"challenges": []map[string]string{challenge}, "wildcard": wild}
		if mode == "malformed-wildcard" && slot == 1 {
			v["wildcard"] = "true"
		}
		write(v)
		return true
	}
	x, y := pub.X.FillBytes(make([]byte, 32)), pub.Y.FillBytes(make([]byte, 32))
	jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, base64.RawURLEncoding.EncodeToString(x), base64.RawURLEncoding.EncodeToString(y))
	thumb := sha256.Sum256([]byte(jwk))
	value := sha256.Sum256([]byte(token + "." + base64.RawURLEncoding.EncodeToString(thumb[:])))
	if !f.dns01.caProof(base64.RawURLEncoding.EncodeToString(value[:])) {
		f.t.Error("independent CA could not read this exact account-bound proof")
		http.Error(w, "dns", 400)
		return true
	}
	if mode == "base-authorization-fails" && slot == 0 {
		w.WriteHeader(400)
		write(map[string]string{"type": "urn:ietf:params:acme:error:dns"})
		return true
	}
	if f.dnsPairProof[slot] {
		f.t.Error("paired DNS challenge replayed")
	}
	f.dnsPairProof[slot] = true
	f.checks++
	f.valid = f.dnsPairProof[0] && f.dnsPairProof[1]
	challenge["status"] = "valid"
	write(challenge)
	return true
}

func TestOwnedDNS01PairChecksWholeAuthorizationSetBeforeTXT(t *testing.T) {
	for _, mode := range []string{"success", "duplicate-claim", "duplicate-proof", "foreign-claim", "malformed-wildcard", "claim-changed", "base-authorization-fails"} {
		t.Run(mode, func(t *testing.T) {
			d := newWireDNSFixture(t, "owned.test")
			d.profile.Pair = true
			b := NewBroker()
			f := fixture(t, b)
			f.mu.Lock()
			f.dns01, f.dnsPair, f.distinctOrders = d, true, true
			f.dnsPairMode, f.dnsPairModeAt = mode, 1
			f.mu.Unlock()
			j := &memoryJournal{}
			o := options(t, f, b, &allowAuthority{}, j)
			cap, err := NewOwnedDNS01(d.profile)
			if err != nil {
				t.Fatal(err)
			}
			o.DNS01, o.Timeout = cap, 10*time.Second
			c, err := New(o)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			req := Request{ID: "pair-test", Binding: Binding{Owner: "owner", Session: "plan", Revision: 1}, Names: cap.Names(), LeafKey: key(t)}
			other := req
			other.Names = []string{"*.other.test", "owned.test"}
			if _, e := c.Issue(context.Background(), other); e == nil {
				t.Fatal("profile permitted different wildcard")
			}
			got, err := c.Issue(context.Background(), req)
			add, del, values := d.readback()
			if !slices.Contains(values, "seed-unrelated") {
				t.Fatal("unrelated TXT was removed")
			}
			switch mode {
			case "success":
				if err != nil || len(got.Chain) == 0 || add != 2 || del != 2 || len(values) != 1 {
					t.Fatal("paired authorization did not complete", err, add, del)
				}
				var proofNames []string
				for _, rec := range j.records {
					if rec.Phase == "dns-active" {
						proofNames = append(proofNames, rec.DNS01Name)
					}
				}
				if !reflect.DeepEqual(proofNames, req.Names) {
					t.Fatal("durable proof not bound to each identifier", proofNames)
				}
			case "base-authorization-fails":
				if err == nil || len(got.Chain) != 0 || add != 2 || del != 1 {
					t.Fatal("bad base proof was not fenced", err, add, del)
				}
			case "claim-changed":
				if err == nil || len(got.Chain) != 0 || add != 1 || del != 0 {
					t.Fatal("changed wildcard flag was not fenced", err, add, del)
				}
			default:
				if err == nil || len(got.Chain) != 0 || add != 0 || del != 0 {
					t.Fatal("bad authorization escaped preflight", err, add, del)
				}
			}
			if mode != "success" {
				r := req
				r.ID = "attempt-again"
				if _, e := c.Issue(context.Background(), r); e == nil || f.orders != 1 || f.finalizePosts != 0 {
					t.Fatal("failure admitted a repeated order/finalize")
				}
			}
		})
	}
}

func TestOwnedDNS01PairRenewalRestoreRequiresBothDistinctProofs(t *testing.T) {
	ctx := t.Context()
	d := newWireDNSFixture(t, "owned.test")
	d.profile.Pair = true
	b := NewBroker()
	f := fixture(t, b)
	f.mu.Lock()
	f.dns01, f.dnsPair, f.distinctOrders, f.firstLifetime = d, true, true, 83*time.Second
	f.mu.Unlock()
	j := &memoryJournal{}
	auth := &allowAuthority{}
	o := options(t, f, b, auth, j)
	cap, err := NewOwnedDNS01(d.profile)
	if err != nil {
		t.Fatal(err)
	}
	o.DNS01 = cap
	initial, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	r := Request{ID: "pair-initial", Binding: Binding{Owner: "owner", Session: "plan", Revision: 1}, Names: cap.Names(), LeafKey: key(t)}
	old, err := initial.Issue(ctx, r)
	account := initial.OwnedDNS01AccountURL()
	initial.Close()
	if err != nil || account == "" {
		t.Fatal("could not pin initial paired leaf", err)
	}
	r.ID, r.PreviousFingerprint = "pair-successor", old.Fingerprint
	j = &memoryJournal{}
	o.Broker, o.Journal = NewBroker(), j
	intent, err := OwnedDNS01RenewalIntent(o, r, account, "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewOwnedDNS01Renewal(o, r, old.Chain, account, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	result, err := c.RenewVerifiedWhenDue(ctx, r)
	if err != nil || len(j.records) != 10 {
		t.Fatal("new paired order did not persist full proof", err)
	}
	want, ok := result.ReplacementFor(old.Fingerprint)
	got, err := RestoreOwnedDNS01Renewal(ctx, j, auth, intent, o.IssuerRoots)
	verified, restored := got.ReplacementFor(old.Fingerprint)
	if !ok || !restored || err != nil || want.Fingerprint != verified.Fingerprint {
		t.Fatal("paired terminal record did not restore the exact leaf", err)
	}
	cases := []struct {
		label  string
		mutate func([]Record) []Record
	}{
		{"truncated", func(r []Record) []Record { return append(r[:5], r[9]) }},
		{"swapped names", func(r []Record) []Record { r[1].DNS01Name = "owned.test"; return r }},
		{"duplicate proof", func(r []Record) []Record {
			for i := range r[5:9] {
				r[5+i].DNS01Value = r[1].DNS01Value
			}
			return r
		}},
		{"different order", func(r []Record) []Record { r[8].OrderURL = r[8].OrderURL + "/other"; return r }},
		{"extra approval", func(r []Record) []Record { return append(r, r[9]) }},
	}
	for _, tc := range cases {
		if bad, err := RestoreOwnedDNS01Renewal(ctx, ownedDNS01TerminalReader(tc.mutate(slices.Clone(j.records))), auth, intent, o.IssuerRoots); err == nil || bad.previous != "" {
			t.Fatalf("paired restoration admitted %s", tc.label)
		}
	}
}

func TestOwnedDNS01PairedRenewalAliasChangeAfterFirstCleanProof(t *testing.T) {
	ctx := t.Context()
	dns := newWireDNSFixture(t, "owned.test")
	dns.profile.Pair = true
	broker := NewBroker()
	ca := fixture(t, broker)
	ca.mu.Lock()
	ca.dns01, ca.dnsPair, ca.distinctOrders, ca.firstLifetime = dns, true, true, 83*time.Second
	ca.mu.Unlock()
	authority := &allowAuthority{}
	opts := options(t, ca, broker, authority, &memoryJournal{})
	scope, err := NewOwnedDNS01(dns.profile)
	if err != nil {
		t.Fatal(err)
	}
	opts.DNS01 = scope
	first, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	request := Request{ID: "alias-before-change", Binding: Binding{Owner: "owner", Session: "plan", Revision: 1}, Names: scope.Names(), LeafKey: key(t)}
	old, err := first.Issue(ctx, request)
	account := first.OwnedDNS01AccountURL()
	first.Close()
	if err != nil || account == "" {
		t.Fatal("initial exact pair and account", err)
	}
	if add, del, rrset := dns.readback(); add != 2 || del != 2 || !slices.Equal(rrset, []string{"seed-unrelated"}) {
		t.Fatal("initial order did not leave exact original TXT", add, del, rrset)
	}

	// Move the CNAME just after the successor's wildcard proof was cleaned.
	// The apex proof must neither update the old destination nor follow the new one.
	dns.mu.Lock()
	dns.aliasDriftAfterChanges = dns.changes + 2
	dns.mu.Unlock()
	request.ID, request.PreviousFingerprint = "alias-changed-after-first-proof", old.Fingerprint
	journal := &memoryJournal{}
	opts.Broker, opts.Journal = NewBroker(), journal
	intent, err := OwnedDNS01RenewalIntent(opts, request, account, "")
	if err != nil {
		t.Fatal(err)
	}
	renew, err := NewOwnedDNS01Renewal(opts, request, old.Chain, account, "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := renew.RenewVerifiedWhenDue(ctx, request)
	renew.Close()
	if _, replaced := result.ReplacementFor(old.Fingerprint); !errors.Is(err, ErrUnknown) || replaced {
		t.Fatal("alias drift yielded a usable successor", err, replaced)
	}
	var acceptedNames []string
	for _, row := range journal.records {
		if row.Phase == "dns-clean" {
			acceptedNames = append(acceptedNames, row.DNS01Name)
		}
	}
	if !slices.Equal(acceptedNames, []string{request.Names[0]}) ||
		len(journal.records) == 0 || journal.records[len(journal.records)-1].Phase != "unknown" {
		t.Fatal("expected exact first proof cleanup and unknown successor")
	}
	if add, del, rrset := dns.readback(); add != 3 || del != 3 || !slices.Equal(rrset, []string{"seed-unrelated"}) {
		t.Fatal("alias drift changed unrelated TXT / admitted second proof", add, del, rrset)
	}
	// Fixing the CNAME does not supply the missing durable outcome authorization.
	dns.mu.Lock()
	dns.aliasDriftAfterChanges = 0
	dns.mu.Unlock()
	if _, err := RestoreOwnedDNS01Renewal(ctx, journal, authority, intent, ca.issuerRoots); err == nil {
		t.Fatal("reopened journal produced an unissued successor")
	}
	opts.Broker = NewBroker()
	if _, err := NewOwnedDNS01Renewal(opts, request, old.Chain, account, ""); !errors.Is(err, ErrUnknown) {
		t.Fatal("fixed alias permitted unsafe automatic reorder", err)
	}
	ca.mu.Lock()
	orders, finalize, proof := ca.orders, ca.finalizePosts, ca.dnsPairProof
	ca.mu.Unlock()
	if orders != 2 || finalize != 1 || proof != [2]bool{false, true} {
		t.Fatal("unexpected issuer progress", orders, finalize, proof)
	}
	leafKey := request.LeafKey.(*ecdsa.PrivateKey)
	for _, name := range request.Names {
		dnsHandshake(t, old.Chain, leafKey, ca.issuerRoots, name, request.Names...)
	}
}
