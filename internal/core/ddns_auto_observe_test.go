package core

import (
	"context"
	"testing"
	"time"

	"happy.local/happy/internal/publicipdiscovery"
)

type autoDNSDiscoveryFixture struct {
	calls   int
	address string
}

func (f *autoDNSDiscoveryFixture) Read(_ context.Context, family publicipdiscovery.Family) (publicipdiscovery.Observation, error) {
	f.calls++
	return publicipdiscovery.Observation{Family: family, Address: f.address}, nil
}
func TestAutoDNSOwnedReadOnlyDispatchNoReplay(t *testing.T) {
	for _, tc := range []struct{ name, current, code string }{
		{"equal", "8.8.8.8", "auto_noop"},
		{"different", "1.1.1.1", "auto_write_requires_review"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, p, owned, q, _ := autoPreviewFixture(t)
			owned.current = tc.current
			review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
			if err != nil {
				t.Fatal(err)
			}
			eligible, err := g.confirmAutoDDNSRearm(p, review)
			if err != nil {
				t.Fatal(err)
			}
			g.now = func() time.Time { return eligible }
			attempt, err := g.reserveAutoDDNSDue(p, q.ID)
			if err != nil || attempt == nil {
				t.Fatal(attempt, err)
			}
			discovery := &autoDNSDiscoveryFixture{address: "8.8.8.8"}
			forged := *attempt
			if err = g.observeAutoDDNSReserved(context.Background(), p, &forged, discovery); err == nil {
				t.Fatal("copied pointer got I/O")
			}
			if reads, writes := owned.counts(); reads != 0 || writes != 0 || discovery.calls != 0 {
				t.Fatal("forged I/O", reads, writes, discovery.calls)
			}
			if err = g.observeAutoDDNSReserved(context.Background(), p, attempt, discovery); err != nil {
				t.Fatal(err)
			}
			if err = g.observeAutoDDNSReserved(context.Background(), p, attempt, discovery); err == nil {
				t.Fatal("retry accepted")
			}
			v, err := decodeAutoDomain(g.state.AutoDNS)
			if err != nil || len(v.active) != 0 || len(v.known) != 1 || v.known[attempt.run.ID].Code != tc.code || v.policies[0].Counters.WritesTotal != 0 {
				t.Fatal(v.known, err)
			}
			if r, w := owned.counts(); r != 1 || w != 0 || discovery.calls != 1 {
				t.Fatal("read once only", r, w, discovery.calls)
			}
		})
	}
}

func TestAutoDNSOwnedObservationAckLossNoDispatch(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g, p, owned, q, _ := autoPreviewFixture(t)
			review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
			if err != nil {
				t.Fatal(err)
			}
			eligible, err := g.confirmAutoDDNSRearm(p, review)
			if err != nil {
				t.Fatal(err)
			}
			g.now = func() time.Time { return eligible }
			attempt, err := g.reserveAutoDDNSDue(p, q.ID)
			if err != nil || attempt == nil {
				t.Fatal(attempt, err)
			}
			fault := &autoFailWriter{base: fileStateWriter{g.path}, after: after}
			g.writer = fault
			source := &autoDNSDiscoveryFixture{address: "8.8.8.8"}
			if err = g.observeAutoDDNSReserved(context.Background(), p, attempt, source); err == nil || err.Error() != "outcome_unknown" {
				t.Fatal("wrong error", err)
			}
			if err = g.observeAutoDDNSReserved(context.Background(), p, attempt, source); err == nil || fault.calls != 1 {
				t.Fatal("replayed ambiguous observation", fault.calls, err)
			}
			if r, w := owned.counts(); r != 0 || w != 0 || source.calls != 0 {
				t.Fatal("network called before second durable ACK", r, w, source.calls)
			}
		})
	}
}
