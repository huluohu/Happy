package core

import (
	"context"
	"happy.local/happy/internal/waf"
	"sync"
)

// Observations deliberately contain only rule IDs, phases and fixed error codes.
// Neither the Gateway mutex nor any request/header/body value enters this callback.
var wafDenyRuntime = &wafRuntime{}

type wafRuntime struct {
	engine            *waf.Engine
	mu                sync.Mutex
	last              waf.Result
	requests, blocked uint64
}

func (r *wafRuntime) observe(v waf.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = v
	if r.requests < 9007199254740991 {
		r.requests++
	}
	if v.Blocked && r.blocked < 9007199254740991 {
		r.blocked++
	}
}
func (g *Gateway) attachWAFLocked(f *forward, s Spec) error {
	if e, ok := g.wafPreparing[s.Name]; ok {
		if e != nil {
			f.waf.Store(&wafRuntime{engine: e})
		}
		return nil
	}
	if g.wafRestartLocked[s.Name] {
		return fail("waf_restart_locked")
	}
	b, ok := wafStateBinding(g.state, s.Name)
	if ok && b.Pending {
		return fail("waf_recovery_required")
	}
	if !ok || !b.Enabled {
		return nil
	}
	if b.Pending || !wafEligible(s) || b.SpecDigest != wafSpecDigest(s) {
		return fail("waf_binding_requires_approval")
	}
	e, err := waf.Compile(context.Background(), b.Versions[len(b.Versions)-1].Policy)
	if err != nil {
		return fail("waf_unavailable")
	}
	f.waf.Store(&wafRuntime{engine: e})
	return nil
}
func (g *Gateway) stopWAFServiceLocked(name string) {
	if f := g.forwards[name]; f != nil {
		f.close()
		delete(g.forwards, name)
		g.runtime[name] = "failed"
	}
	g.syncHTTPListenersLocked()
}
