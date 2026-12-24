package core

// ServicesView is what the service pages read: the configuration the asking
// principal may see and how each service is doing. The jobs, audit and
// snapshots that /api/state carries with them stay with the pages that need
// them, so a status table can be refreshed without them.
type ServicesView struct {
	Version               uint64                          `json:"version"`
	AppliedVersion        uint64                          `json:"appliedVersion"`
	WriteBlocked          bool                            `json:"writeBlocked"`
	Services              []Spec                          `json:"services"`
	Runtime               map[string]string               `json:"runtime"`
	ForwardingDiagnostics map[string]ForwardingDiagnostic `json:"forwardingDiagnostics,omitzero"`
	HTTPDiagnostics       map[string]HTTPDiagnostic       `json:"httpDiagnostics,omitzero"`
}

// Services is read-only and already limited to what the principal may see.
func (g *Gateway) Services(p Principal) (ServicesView, error) {
	s, e := g.Snapshot(p)
	if e != nil {
		return ServicesView{}, e
	}
	view := ServicesView{
		Version:               s.Version,
		AppliedVersion:        s.AppliedVersion,
		WriteBlocked:          s.WriteBlocked,
		Services:              s.Services,
		Runtime:               s.Runtime,
		ForwardingDiagnostics: s.ForwardingDiagnostics,
		HTTPDiagnostics:       s.HTTPDiagnostics,
	}
	// An instance with nothing configured shows two empty collections, not nulls.
	if view.Services == nil {
		view.Services = []Spec{}
	}
	if view.Runtime == nil {
		view.Runtime = map[string]string{}
	}
	return view, nil
}
