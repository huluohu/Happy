//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
	"sync"
	"time"
)

type namedHTTPPreview struct {
	token  string
	owner  [2]string
	expiry time.Time
	review frpingress.RetirementReview
}
type namedFRPManagement struct {
	entry   namedEntry
	mu      sync.Mutex
	preview *namedHTTPPreview
}

func (m *namedFRPManagement) listening() bool {
	return m.entry.listener != nil && m.entry.listener.Err() == nil
}

func (m *namedFRPManagement) ViewNamed() server.NamedFRPPairView {
	p := m.entry.pair
	_, version, retired := p.retire.Snapshot()
	result := server.NamedFRPPairView{Port: m.entry.addr.Port(), Version: version}
	for i, w := range p.workers {
		w.mu.Lock()
		state, rev := w.state, w.revision
		if !m.listening() || w.ctx.Err() != nil || w.closeDone != nil || w.profile != p.profiles[i] {
			state = "unavailable"
			rev = ""
		}
		w.mu.Unlock()
		if retired[i] {
			state = "retired"
			rev = ""
		}
		result.Services[i] = server.NamedFRPServiceView{Slot: [2]string{"a", "b"}[i], Host: p.routeHosts[i], State: state, Revision: rev}
	}
	return result
}
func (m *namedFRPManagement) ControlNamed(ctx context.Context, owner [2]string, q server.NamedFRPControlRequest, live func() bool) server.NamedFRPControlResult {
	refuse := server.NamedFRPControlResult{Status: "refused"}
	if ctx.Err() != nil || !m.listening() || owner[0] == "" || owner[1] == "" || !live() {
		return refuse
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	unlink := context.AfterFunc(m.entry.listener, cancel)
	defer unlink()
	var slot frpingress.Slot
	switch q.Slot {
	case "a":
		slot = frpingress.Primary
	case "b":
		slot = frpingress.Secondary
	default:
		return refuse
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil || !m.listening() || !live() {
		return refuse
	}
	p := m.entry.pair
	switch q.Action {
	case "start":
		if !q.Confirm || q.Preview != "" || q.Revision == "" || q.Version == 0 {
			return refuse
		}
		m.preview = nil
		if _, e := p.startWhileListening(ctx, slot, q.Version, q.Revision, m.entry.listener); e != nil {
			return refuse
		}
		return server.NamedFRPControlResult{Status: "start_requested", Slot: q.Slot}
	case "preview-retirement":
		if q.Confirm || q.Preview != "" || q.Revision != "" || q.Version == 0 {
			return refuse
		}
		digest, version, retired := p.retire.Snapshot()
		got, e := p.ObserveNamed(ctx)
		if e != nil || digest != got.Binding || retired[slot] || q.Version != version ||
			got.Runs[slot] == ([32]byte{}) || got.Runs[1-slot] == ([32]byte{}) {
			return refuse
		}
		token := rand.Text()
		m.preview = &namedHTTPPreview{token: token, owner: owner, expiry: time.Now().Add(time.Minute), review: frpingress.RetirementReview{
			Slot: slot, Binding: digest, Version: version, Run: got.Runs[slot], SiblingRun: got.Runs[1-slot],
		}}
		return server.NamedFRPControlResult{Status: "preview", Preview: token, Slot: q.Slot, Host: p.routeHosts[slot], OtherHost: p.routeHosts[1-slot], Port: m.entry.addr.Port()}
	case "retire":
		if !q.Confirm || q.Preview == "" || q.Revision != "" || q.Version != 0 {
			return refuse
		}
		preview := m.preview
		if preview == nil || preview.owner != owner || preview.review.Slot != slot || !time.Now().Before(preview.expiry) ||
			subtle.ConstantTimeCompare([]byte(preview.token), []byte(q.Preview)) != 1 {
			return refuse
		}
		m.preview = nil
		if !live() || ctx.Err() != nil || !m.listening() {
			return refuse
		}
		r, e := p.retireWhileListening(ctx, preview.review, m.entry.listener)
		status := "retired"
		if e != nil {
			if !r.Durable && !r.Drained && !r.WorkerStopped {
				return server.NamedFRPControlResult{Status: "unconfirmed", Slot: q.Slot}
			}
			status = "unconfirmed"
		}
		return server.NamedFRPControlResult{Status: status, Slot: q.Slot, Host: p.routeHosts[slot], Durable: r.Durable, Drained: r.Drained, WorkerStopped: r.WorkerStopped, SameSiblingObserved: r.SameSiblingObserved}
	default:
		return refuse
	}
}
