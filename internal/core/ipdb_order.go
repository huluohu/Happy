package core

import (
	"net/netip"
	"sort"
)

type IPDBStep struct {
	Name     string `json:"name"`
	Priority int    `json:"priority"`
	Status   string `json:"status"`
	SHA256   string `json:"sha256"`
}
type IPDBResolution struct {
	Address  string      `json:"address"`
	Version  uint64      `json:"version"`
	Matched  bool        `json:"matched"`
	Name     string      `json:"name,omitempty"`
	Region   string      `json:"region,omitempty"`
	Database *IPDatabase `json:"database,omitempty"`
	Steps    []IPDBStep  `json:"steps"`
}

func (g *Gateway) QueryIPDatabases(p Principal, address string) (IPDBResolution, error) {
	if e := authorize(p, false); e != nil {
		return IPDBResolution{}, e
	}
	if len(address) > 64 {
		return IPDBResolution{}, fail("ipdb_address")
	}
	ip, e := netip.ParseAddr(address)
	if e != nil || ip.Zone() != "" {
		return IPDBResolution{}, fail("ipdb_address")
	}
	ip = ip.Unmap()
	select {
	case g.ipdbReadBudget <- struct{}{}:
		defer func() { <-g.ipdbReadBudget }()
	default:
		return IPDBResolution{}, fail("ipdb_busy")
	}
	type candidate struct {
		spec Spec
		db   *ipDatabase
	}
	family := 6
	if ip.Is4() {
		family = 4
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, false); e != nil {
		g.mu.Unlock()
		return IPDBResolution{}, e
	}
	if g.closed {
		g.mu.Unlock()
		return IPDBResolution{}, fail("closed")
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return IPDBResolution{}, fail("recovery_required")
	}
	candidates := []candidate{}
	for _, s := range g.state.Services {
		if s.Kind != "ipdb" || s.IPDBPriority == 0 || s.Database.Family != family {
			continue
		}
		// Authorize the entire order before exposing even an earlier successful match.
		if !auditAccess(p, s.Name) {
			g.mu.Unlock()
			return IPDBResolution{}, fail("forbidden")
		}
		candidates = append(candidates, candidate{copySpec(s), g.ipdbActive[s.Name]})
	}
	version := g.state.Version
	g.mu.Unlock()
	if len(candidates) == 0 {
		return IPDBResolution{}, fail("ipdb_order_empty")
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i].spec, candidates[j].spec
		if a.IPDBPriority == b.IPDBPriority {
			return a.Name < b.Name
		}
		return a.IPDBPriority < b.IPDBPriority
	})
	result := IPDBResolution{Address: ip.String(), Version: version, Steps: []IPDBStep{}}
	available := false
	for _, c := range candidates {
		step := IPDBStep{Name: c.spec.Name, Priority: c.spec.IPDBPriority, SHA256: c.spec.Database.SHA256}
		if !c.spec.Enabled {
			step.Status = "skipped_disabled"
			result.Steps = append(result.Steps, step)
			continue
		}
		if c.db == nil || c.db.info != *c.spec.Database {
			return IPDBResolution{}, fail("ipdb_unavailable")
		}
		available = true
		region, e := c.db.lookup(ip)
		if e != nil {
			return IPDBResolution{}, e
		}
		step.Status = "empty"
		if region != "" {
			step.Status = "matched"
			result.Matched = true
			result.Name = c.spec.Name
			result.Region = region
			info := c.db.info
			result.Database = &info
		}
		result.Steps = append(result.Steps, step)
		if result.Matched {
			return result, nil
		}
	}
	if !available {
		return IPDBResolution{}, fail("ipdb_unavailable")
	}
	return result, nil
}
