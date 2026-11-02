package core

// This context is constructed only after resolving a same-object saved snapshot.
// The plan ID binds operation and historical revision in addition to the exact
// resulting Spec digest; Execute compares all three on idempotency-key reuse.
type objectRestoreApproval struct {
	BaseVersion, SnapshotVersion uint64
	Operation                    string
}

func (g *Gateway) PreviewIPDBRestore(p Principal, name string, version uint64) (Plan, error) {
	return g.previewHistorical(p, name, version, "ipdb", "ipdb.restore")
}
func (g *Gateway) previewHistorical(p Principal, name string, version uint64, kind, operation string) (Plan, error) {
	missing, unavailable := "ipdb_history_missing", "ipdb_unavailable"
	if kind == "certificate" {
		missing, unavailable = "certificate_history_missing", "certificate_unavailable"
	}
	if e := g.authorizePrincipal(p, true); e != nil {
		return Plan{}, e
	}
	if !auditAccess(p, name) {
		return Plan{}, fail("forbidden")
	}
	if !namePattern.MatchString(name) {
		return Plan{}, fail(missing)
	}
	if kind == "ipdb" {
		select {
		case g.ipdbBudget <- struct{}{}:
			defer func() { <-g.ipdbBudget }()
		default:
			return Plan{}, fail("ipdb_busy")
		}
	}
	g.mu.Lock()
	if e := g.authorizeLocked(p, true); e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	if g.closed {
		g.mu.Unlock()
		return Plan{}, fail("closed")
	}
	if g.state.WriteBlocked {
		g.mu.Unlock()
		return Plan{}, fail("recovery_required")
	}
	current := false
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == kind {
			current = true
		}
	}
	if !current {
		g.mu.Unlock()
		return Plan{}, fail(unavailable)
	}
	var selected Spec
	found := 0
	if version < g.state.Version {
		for _, snapshot := range g.state.Snapshots {
			if snapshot.Version != version {
				continue
			}
			for _, s := range snapshot.Services {
				if s.Name == name && s.Kind == kind {
					selected = copySpec(s)
					found++
				}
			}
		}
	}
	base := g.state.Version
	g.mu.Unlock()
	if found != 1 {
		return Plan{}, fail(missing)
	}
	var db *ipDatabase
	if kind == "ipdb" {
		var e error
		db, e = g.loadIPDatabase(selected)
		if e != nil {
			return Plan{}, e
		}
	}
	return g.previewWithRestore(p, selected, db, &objectRestoreApproval{BaseVersion: base, SnapshotVersion: version, Operation: operation})
}
