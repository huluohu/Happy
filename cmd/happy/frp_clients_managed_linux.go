//go:build linux

package main

import (
	"context"
	"errors"
	"sync"

	"happy.local/happy/internal/server"
)

// The two slots per role share configuration checks, not a worker lifecycle.
// A connector only dials loopback; reject a configuration that would dial a
// managed visitor instead of the selected local service.
type managedFRPClients struct {
	mu      sync.Mutex
	workers [4]*managedFRPVisitor
}

type managedFRPClientSlot struct {
	group *managedFRPClients
	index int
}

func openManagedFRPClients(ctx context.Context, data, binary, digest string, managementPort int) (*managedFRPClients, error) {
	g := &managedFRPClients{}
	slots := [...]struct{ role, file string }{
		{"visitor", managedFRPVisitorFile},
		{"visitor", "frp-visitor-secondary-v1.json"},
		{"connector", managedFRPConnectorFile},
		{"connector", "frp-connector-secondary-v1.json"},
	}
	for i, s := range slots {
		w, err := openManagedFRPClientRole(ctx, data, binary, digest, s.role, s.file, managementPort)
		if err != nil {
			g.Close()
			return nil, err
		}
		g.workers[i] = w
	}
	return g, nil
}

func (g *managedFRPClients) Close() {
	for _, w := range g.workers {
		if w != nil {
			w.Close()
		}
	}
}

func (g *managedFRPClients) slot(i int) *managedFRPClientSlot {
	return &managedFRPClientSlot{group: g, index: i}
}

func (s *managedFRPClientSlot) View() server.FRPVisitorView {
	return s.group.workers[s.index].View()
}

func (s *managedFRPClientSlot) Change(c server.FRPVisitorCommand) (server.FRPVisitorView, error) {
	g := s.group
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.workers[s.index]
	now := w.View()
	if !c.Confirm || c.Revision != now.Revision {
		return now, errors.New("frp_visitor_conflict")
	}
	p := relayWorkerProfile(w)
	if c.Action == "save" {
		p = &c.Profile
	}
	if p != nil && (c.Action == "save" || c.Action == "start") {
		for i, other := range g.workers {
			if i == s.index {
				continue
			}
			q := relayWorkerProfile(other)
			if q == nil {
				continue
			}
			switch {
			case w.role == other.role:
				if w.role == "visitor" && p.VisitorPort == q.VisitorPort {
					return now, errors.New("frp_visitor_port_in_use")
				}
				if p.RelayIP == q.RelayIP && p.RelayPort == q.RelayPort && !differentManagedFRPServices(*p, *q) {
					return now, errors.New("frp_visitor_conflict")
				}
			case w.role == "visitor" && p.VisitorPort == q.TargetPort,
				w.role == "connector" && p.TargetPort == q.VisitorPort:
				return now, errors.New("frp_visitor_port_in_use")
			}
		}
	}
	return w.Change(c)
}

func differentManagedFRPServices(a, b server.FRPVisitorProfile) bool {
	if a.NamedTLSHost != "" || b.NamedTLSHost != "" {
		// Independent routed workers may legitimately use the same STCP service
		// name, but a legacy/no-SNI peer is not an independent route.
		return a.NamedTLSHost != "" && b.NamedTLSHost != "" && a.NamedTLSHost != b.NamedTLSHost
	}
	return a.ServiceName != "" && b.ServiceName != "" && a.ServiceName != b.ServiceName
}
