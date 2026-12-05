package core

func (g *Gateway) QueryBulkStopReceipts(p Principal, items []BulkStopReceiptQuery) ([]BulkStopReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.authorizeLocked(p, false); e != nil {
		return nil, e
	}
	if len(items) < 1 || len(items) > 128 {
		return nil, fail("invalid_input")
	}
	seen := map[string]bool{}
	for _, q := range items {
		if !namePattern.MatchString(q.Name) || len(q.ChildPlanID) != 48 || seen[q.Name+":"+q.ChildPlanID] {
			return nil, fail("invalid_input")
		}
		seen[q.Name+":"+q.ChildPlanID] = true
	}
	out := make([]BulkStopReceipt, 0, len(items))
	for _, q := range items {
		item := BulkStopReceipt{Name: q.Name, ChildPlanID: q.ChildPlanID, Observation: "unresolved"}
		if j, ok := bulkStopReceiptProof(g.state, p, q.Name, q.ChildPlanID); ok {
			item.Observation = "receipt"
			item.Job = &BulkStopReceiptJob{ID: j.ID, Status: j.Status, Code: bulkStopSafeCode(j.Code), Version: j.Version, At: j.At}
		}
		out = append(out, item)
	}
	return out, nil
}
func bulkStopReceiptProof(s diskState, p Principal, name, id string) (Job, bool) {
	if !auditAccess(p, name) {
		return Job{}, false
	}
	var j Job
	matches := 0
	for _, v := range s.Jobs {
		if v.PlanID == id && v.Actor == p.Actor && v.Service == name {
			j = v
			matches++
		}
	}
	if matches != 1 || j.Operation != "" || j.RestoreVersion != 0 || j.Version == 0 || !auditStatuses[j.Status] {
		return Job{}, false
	}
	owners := 0
	for _, v := range s.Jobs {
		if v.Version == j.Version && !observationOperation(v.Operation) {
			owners++
		}
	}
	if owners != 1 {
		return Job{}, false
	}
	var before, after []Spec
	nb, na := 0, 0
	bi, ai := -1, -1
	for i, v := range s.Snapshots {
		if v.Version == j.Version-1 {
			before = v.Services
			nb++
			bi = i
		}
		if v.Version == j.Version {
			after = v.Services
			na++
			ai = i
		}
	}
	if s.Version == j.Version {
		after = s.Services
		na++
		ai = len(s.Snapshots)
	}
	if nb != 1 || na != 1 || ai != bi+1 || len(before) != len(after) {
		return Job{}, false
	}
	changed := 0
	for i, b := range before {
		a := after[i]
		if b.Name != a.Name {
			return Job{}, false
		}
		if digest(b) == digest(a) {
			continue
		}
		if b.Name != name || !bulkStopKind(b) || !b.Enabled || a.Enabled {
			return Job{}, false
		}
		copy := copySpec(b)
		copy.Enabled = false
		if digest(copy) != digest(a) || digest(a) != j.Digest {
			return Job{}, false
		}
		changed++
	}
	if changed != 1 {
		return Job{}, false
	}
	return j, true
}
