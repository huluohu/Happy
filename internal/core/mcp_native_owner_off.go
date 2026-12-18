package core

const nativeMCPOwnerOff = "off"

// RetireNativeMCPAsOwner is a one-way app setting. It does not confer a
// management transport or alter the independent trusted startup policy.
func (g *Gateway) RetireNativeMCPAsOwner(p Principal, version uint64) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if e := g.mcpOwnerLocked(p); e != nil {
		return e
	}
	if version != g.state.Version {
		return fail("config_conflict")
	}
	s := g.mcpStoreLocked()
	if s.ownerOffUnknown {
		return fail("outcome_unknown")
	}
	if g.state.NativeMCPOwnerMode == nativeMCPOwnerOff {
		return nil
	}
	// This write changes only restrictive native-MCP policy. In particular it
	// does not alter service versions, settings or forwarding listeners.
	next := g.state
	next.NativeMCPOwnerMode = nativeMCPOwnerOff
	if e := stateCapacity(next); e != nil {
		return e
	}
	for id := range s.plans {
		s.dropPlan(id)
	}
	for _, record := range s.grants {
		if record.view.Status == "active" {
			record.view.Status = "invalidated"
		}
		clear(record.token[:])
	}
	err := g.writer.Save(next)
	// Even after an ambiguous result, this process cannot write a snapshot
	// that deliberately removes OFF, or report that it became durable.
	g.state = next
	if err != nil {
		s.ownerOffUnknown = true
		return fail("outcome_unknown")
	}
	return nil
}
