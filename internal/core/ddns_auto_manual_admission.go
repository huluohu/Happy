package core

// autoDNSTargetFencedLocked is a read-only guard on the authoritative private
// snapshot. Caller holds g.mu. Service names and credential aliases cannot
// change a provider's immutable zone/record target. Invalid snapshots fail shut.
func (g *Gateway) autoDNSTargetFencedLocked(zone, record string) bool {
	if g.state.AutoDNS == nil {
		return g.state.Schema == autoDNSSchema
	}
	if g.state.Schema != autoDNSSchema || g.state.Identity == nil {
		return true
	}
	v, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil {
		return true
	}
	for _, r := range v.active {
		if r.Target.ZoneID == zone && r.Target.RecordID == record {
			return true
		}
	}
	for _, f := range v.fences {
		if f != nil && f.Run.Target.ZoneID == zone && f.Run.Target.RecordID == record {
			return true
		}
	}
	return false
}
