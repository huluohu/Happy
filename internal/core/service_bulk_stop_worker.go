package core

func (g *Gateway) runBulkStop(id string) {
	defer g.bulkStopWorkers.Done()
	for index := 0; ; index++ {
		g.mu.Lock()
		b := g.bulkStops[id]
		if b == nil || b.status.State != "running" {
			g.mu.Unlock()
			return
		}
		if index == len(b.items) {
			g.finishBulkStopLocked(b, "completed", "")
			g.mu.Unlock()
			return
		}
		if g.closed {
			g.finishBulkStopLocked(b, "cancelled", "closed")
			g.mu.Unlock()
			return
		}
		if b.status.CancelRequested {
			g.finishBulkStopLocked(b, "cancelled", "cancelled")
			g.mu.Unlock()
			return
		}
		if !g.now().Before(*b.status.DeadlineAt) {
			g.finishBulkStopLocked(b, "halted", "deadline")
			g.mu.Unlock()
			return
		}
		if e := g.bulkStopOwnerLocked(b.owner); e != nil {
			g.finishBulkStopLocked(b, "halted", e.Error())
			g.mu.Unlock()
			return
		}
		if g.state.Version != b.status.ExpectedVersion {
			g.finishBulkStopLocked(b, "halted", "version_changed")
			g.mu.Unlock()
			return
		}
		item := b.items[index]
		review := b.review.Items[index]
		after := copySpec(item.before)
		after.Enabled = false
		exact, ok := g.exactStopLocked(after, "")
		if !ok || digest(exact) != review.AfterDigest {
			g.finishBulkStopLocked(b, "halted", "version_changed")
			g.mu.Unlock()
			return
		}
		before := copySpec(item.before)
		plan := Plan{ID: review.ChildPlanID, Actor: b.owner.Actor, Session: b.owner.Session, authority: b.owner.authority, IdentityEpoch: b.owner.IdentityEpoch, AuthVersion: b.owner.AuthVersion, IdentityVersion: b.identityVersion, Version: b.status.ExpectedVersion, Before: &before, After: after, Digest: review.AfterDigest, Expires: *b.status.DeadlineAt}
		b.status.Items[index].State = "running"
		job, e := g.executePlanLocked(b.owner, plan, item.key, b.owner.Actor+":"+item.key)
		current := &b.status.Items[index]
		if e != nil {
			current.Code = bulkStopSafeCode(e.Error())
			current.State = "not_attempted"
			if e.Error() == "outcome_unknown" {
				current.State = "unknown"
				g.finishBulkStopLocked(b, "unknown", e.Error())
			} else {
				g.finishBulkStopLocked(b, "halted", e.Error())
			}
			g.mu.Unlock()
			return
		}
		current.JobID = job.ID
		current.Version = job.Version
		current.Code = bulkStopSafeCode(job.Code)
		if job.Status != "succeeded" {
			current.State = "unknown"
			state := "unknown"
			if job.Status == "failed" {
				current.State = "failed"
				state = "halted"
			}
			g.finishBulkStopLocked(b, state, job.Code)
			g.mu.Unlock()
			return
		}
		current.State = "succeeded"
		b.status.ExpectedVersion++
		if g.state.Version != b.status.ExpectedVersion {
			g.finishBulkStopLocked(b, "halted", "version_changed")
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
	}
}
