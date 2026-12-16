//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/server"
)

func TestOrdinaryTCPProfilePinsIndependentEndpoints(t *testing.T) {
	base := `{"version":1,"namespace":"local","controlPort":24440,"services":[{"id":"alpha","relayPort":24441,"targetPort":24451,"credentials":"/private/a"},{"id":"beta","relayPort":24442,"targetPort":24452,"credentials":"/private/b"}]}`
	if _, err := parseOrdinaryTCPProfile([]byte(base), []int{16666}); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []string{
		strings.Replace(base, `"beta"`, `"alpha"`, 1),
		strings.Replace(base, `24442`, `24441`, 1),
		strings.Replace(base, `24442`, `16666`, 1),
		strings.Replace(base, `24451`, `24442`, 1),
		strings.Replace(base, `/private/a`, `/private/b`, 1),
		strings.Replace(base, `/private/a`, `../a`, 1),
		strings.Replace(base, `"local"`, `"unauthenticated.example"`, 1),
		strings.Replace(base, `"id":"alpha"`, `"id":"alpha","id":"second"`, 1),
		strings.Replace(base, `"version":1`, `"version":1,"relay":"external.example"`, 1),
	} {
		if _, err := parseOrdinaryTCPProfile([]byte(changed), []int{16666}); err == nil {
			t.Fatal("accepted ambiguous or unauthorized scope")
		}
	}
}

func TestOrdinaryTCPStopWaitsOnlyForExactOwnedGeneration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aCanceled, allowA, bCanceled := make(chan struct{}), make(chan struct{}), make(chan struct{})
	observing, allowReadback := make(chan struct{}), make(chan struct{})
	p := ordinaryTCPProfile{Namespace: "local", ControlPort: 24440, Services: []ordinaryTCPService{{ID: "alpha"}, {ID: "beta"}}}
	m, err := newOrdinaryTCPManager(ctx, &p, func(ctx context.Context, svc ordinaryTCPService, started io.Writer) error {
		_, _ = io.WriteString(started, "started")
		<-ctx.Done()
		if svc.ID == "alpha" {
			close(aCanceled)
			<-allowA
		} else {
			close(bCanceled)
		}
		return errFRPPeerManagedCanceled
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	defer func() {
		select {
		case <-allowReadback:
		default:
			close(allowReadback)
		}
	}()
	m.observe = func(context.Context, int) string {
		close(observing)
		<-allowReadback
		return "refused"
	}
	defer func() {
		select {
		case <-allowA:
		default:
			close(allowA)
		}
	}()
	wait := func(id, state string) server.OrdinaryTCPView {
		t.Helper()
		for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
			for _, row := range m.Views() {
				if row.ID == id && row.State == state {
					return row
				}
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("%s did not reach %s", id, state)
		return server.OrdinaryTCPView{}
	}
	prepare := func(view server.OrdinaryTCPView, action string) server.OrdinaryTCPCommand {
		t.Helper()
		c := server.OrdinaryTCPCommand{ID: view.ID, Revision: view.Revision, Action: action, Actor: "owner", Session: "session"}
		p, err := m.Review(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		c.Plan, c.Confirm = p.Plan, true
		return c
	}
	for _, id := range []string{"alpha", "beta"} {
		if _, err := m.Change(ctx, prepare(wait(id, "stopped"), "start")); err != nil {
			t.Fatal(err)
		}
	}
	a, b := wait("alpha", "running"), wait("beta", "running")
	stop := prepare(a, "stop")
	for _, altered := range []server.OrdinaryTCPCommand{
		{ID: a.ID, Revision: a.Revision, Action: "stop", Confirm: true, Actor: stop.Actor, Session: stop.Session},
		{ID: b.ID, Revision: b.Revision, Action: "stop", Confirm: true, Plan: stop.Plan, Actor: stop.Actor, Session: stop.Session},
		{ID: a.ID, Revision: a.Revision, Action: "stop", Confirm: true, Plan: stop.Plan, Actor: stop.Actor, Session: "different"},
	} {
		if _, err := m.Change(ctx, altered); !errors.Is(err, errOrdinaryTCPConflict) {
			t.Fatal("unissued/cross-service/cross-session plan accepted", err)
		}
	}
	result := make(chan server.OrdinaryTCPView, 1)
	go func() {
		view, err := m.Change(ctx, stop)
		if err != nil {
			result <- server.OrdinaryTCPView{}
			return
		}
		result <- view
	}()
	select {
	case <-aCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("selected child was not canceled")
	}
	wait("alpha", "stopping")
	select {
	case <-result:
		t.Fatal("stop acknowledged before Wait completed")
	case <-bCanceled:
		t.Fatal("stop canceled the sibling")
	default:
	}
	close(allowA)
	select {
	case <-observing:
	case <-time.After(2 * time.Second):
		t.Fatal("owned A was not observed after child exit")
	}
	sibling := make(chan error, 1)
	go func() {
		_, err := m.Review(ctx, server.OrdinaryTCPCommand{ID: b.ID, Revision: b.Revision, Action: "stop", Actor: "owner", Session: "session"})
		sibling <- err
	}()
	select {
	case err := <-sibling:
		if err != nil {
			t.Fatal("A observation blocked B review", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("A observation held the controller lock")
	}
	close(allowReadback)
	select {
	case got := <-result:
		if got.ID != a.ID || got.StoppedFromRevision != a.Revision || got.State != "stopped" || got.Revision == a.Revision || got.ActionPlan != stop.Plan || got.RelayPortObservation != "refused" {
			t.Fatal("bad exact stop receipt", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not settle")
	}
	if _, err := m.Change(ctx, stop); !errors.Is(err, errOrdinaryTCPConflict) {
		t.Fatal("replayed stop was not rejected", err)
	}
	if wait("alpha", "stopped").StoppedFromRevision != "" || wait("beta", "running").Revision != b.Revision {
		t.Fatal("borrowed a receipt or changed B")
	}
}

func TestOrdinaryTCPRendererKeepsExplicitUniqueNameAndDefault(t *testing.T) {
	args := []string{"--role=connector", "--mode=tcp", "--binary=/private/frpc", "--sha256=" + strings.Repeat("a", 64),
		"--control-ip=127.0.0.1", "--control-port=24440", "--relay-port=24441", "--target-port=24451", "--credentials=/private/alpha"}
	p, err := parseFRPPeer(args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderFRPPeer(p), `name = "happy-peer-tcp"`) {
		t.Fatal("changed the existing CLI default")
	}
	p.service = ordinaryTCPProxyName("local", "alpha")
	other := ordinaryTCPProxyName("local", "beta")
	out := renderFRPPeer(p)
	if !validFRPServiceName(p.service) || !validFRPServiceName(other) ||
		p.service == other || strings.Count(out, "[[proxies]]") != 1 ||
		!strings.Contains(out, `name = "`+p.service+`"`) || strings.Contains(out, "webServer") {
		t.Fatal("ordinary worker config does not retain one owned proxy")
	}
}
