package core

import (
	"context"
	"crypto/x509"
	"os"
	"testing"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

// Fixture for the forthcoming durable native two-window controller. This
// intentionally exercises only the owned CA and protocol scheduler; it is not
// a CLI path, restart recovery evidence or a rolling product implementation.
type twoWindowFixtureJournal struct{ records []acmeissuer.Record }

func (m *twoWindowFixtureJournal) Load(context.Context) ([]acmeissuer.Record, error) {
	return append([]acmeissuer.Record{}, m.records...), nil
}
func (m *twoWindowFixtureJournal) Save(_ context.Context, row acmeissuer.Record) error {
	m.records = append(m.records, row)
	return nil
}

type twoWindowFixtureAuthority func(acmeissuer.Intent) bool

func (a twoWindowFixtureAuthority) Check(ctx context.Context, i acmeissuer.Intent) error {
	if ctx.Err() != nil || !a(i) {
		return acmeissuer.ErrDenied
	}
	return nil
}

func TestOwnedCAFixtureSupportsTwoSuccessiveDueWindows(t *testing.T) {
	if os.Getenv("HAPPY_ACME_ROLLING_FIXTURE") != "1" {
		t.Skip("explicit real-time owned fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	f := newFreshWireFixture(t)
	f.firstLifetime = 102 * time.Second
	f.renewedLifetimes = []time.Duration{109 * time.Second, 4 * time.Minute}
	f.distinctOrders, f.omitRenewedRoot = true, true
	broker := acmeissuer.NewBroker()
	f.challengeHost = "owned.test"
	f.challenge.Config.Handler = broker
	f.challenge.Start()
	transport := x509.NewCertPool()
	transport.AddCert(f.server.Certificate())
	binding := acmeissuer.Binding{Owner: "owner", Session: "bounded-fixture", Revision: 1}
	var wantPrevious string
	var wantID = "first"
	authority := twoWindowFixtureAuthority(func(i acmeissuer.Intent) bool {
		return i.ID == wantID && i.Binding == binding &&
			i.PreviousFingerprint == wantPrevious && len(i.Names) == 1 && i.Names[0] == "owned.test"
	})
	journal := new(twoWindowFixtureJournal)
	c, err := acmeissuer.New(acmeissuer.Options{DirectoryURL: f.url("directory"), Address: f.server.Listener.Addr().String(),
		AccountKey: freshWireKey(t), Authority: authority, Journal: journal, Broker: broker,
		TransportRoots: transport, IssuerRoots: f.issuerRoots, Timeout: 7 * time.Second, MaxRequests: 48})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	key := freshWireKey(t)
	request := acmeissuer.Request{ID: wantID, Binding: binding, Names: []string{"owned.test"}, LeafKey: key}
	prev, err := c.Issue(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	for k, id := range []string{"next", "third"} {
		leaf, e := x509.ParseCertificate(prev.Chain[0])
		if e != nil {
			t.Fatal(e)
		}
		window := observedCertificateRenewalWindow(leaf, time.Now())
		if window == nil || time.Now().After(window.StartsAt) {
			t.Fatal("fixture did not exercise a future window", k)
		}
		wantID, wantPrevious = id, prev.Fingerprint
		request.ID, request.PreviousFingerprint = id, prev.Fingerprint
		schedule := nativeACMESchedule{due: window.StartsAt, expiry: leaf.NotAfter.UTC()}
		var successor acmeissuer.Result
		_, e = schedule.run(ctx, leaf.NotAfter.UTC(), time.Now, waitNativeACMESchedule, func() bool { return true }, func(ctx context.Context) (bool, error) {
			var err error
			successor, err = c.RenewWhenDue(ctx, request)
			return err == nil, err
		})
		if e != nil || successor.Fingerprint == prev.Fingerprint || len(successor.Chain) == 0 {
			t.Fatal("fixture generation did not renew", k, e)
		}
		prev = successor
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accountPosts != 1 || f.orders != 3 || f.checks != 3 || f.finalizePosts != 3 {
		t.Fatalf("expected one own account and three successive validated leaves: %d/%d/%d/%d", f.accountPosts, f.orders, f.checks, f.finalizePosts)
	}
}
