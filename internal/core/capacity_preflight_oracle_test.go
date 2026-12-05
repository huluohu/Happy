// Frozen f981c2aaa0bdfef309569f6620b3464c562ea09a gateway.go function.
// Original function SHA256 4355fe25b7fb2d4bfb0286be38fc4eabd18029d716a2e1b4bd6c2ccd18a79527
// Only method name changed; retained as differential oracle.
package core

func (g *Gateway) executePlanBeforePreflightOptimizationLocked(p Principal, plan Plan, key, index string) (Job, error) {
	if e := g.authorizeLocked(p, true); e != nil {
		return Job{}, e
	}
	g.refreshRuntimeLocked()
	if g.closed {
		return Job{}, fail("closed")
	}
	if g.state.WriteBlocked {
		return Job{}, fail("recovery_required")
	}
	if len(key) < 3 || len(key) > 128 || index != p.Actor+":"+key {
		return Job{}, fail("invalid_key")
	}
	if _, exists := g.state.Keys[index]; exists {
		return Job{}, fail("idempotency_conflict")
	}
	id := plan.ID

	if plan.Operation == wolSendOperation || plan.Operation == stunProbeOperation || plan.Operation == frontendTLSOperation || plan.Operation == wafOperation {
		return Job{}, fail("typed_operation_required")
	}
	if !auditAccess(p, plan.After.Name) {
		return Job{}, fail("forbidden")
	}
	if e := g.webdavConfigurationLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := g.grpcConfigurationOwnerLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if (isHTTPText(plan.After) || plan.After.Kind == "grpc") && g.state.Identity == nil {
		return Job{}, fail("identity_uninitialized")
	}
	if e := g.sharedHTTPAuthorityLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := g.networkOwnerLocked(p, plan.After); e != nil {
		return Job{}, e
	}
	if e := validateRedirectManagementHost(plan.After, g.managementHost); e != nil {
		return Job{}, e
	}
	if e := validateManagementPort(plan.After, g.managementPort); e != nil {
		return Job{}, e
	}
	for _, before := range g.state.Services {
		if before.Name == plan.After.Name && webdavChangeRequiresStop(before, plan.After) {
			return Job{}, fail("webdav_change_requires_stop")
		}
	}
	if plan.After.Kind == "grpc" || hasGRPCServices(g.state.Services) {
		for _, old := range g.state.Services {
			if old.Name == plan.After.Name && grpcChangeRequiresStop(old, plan.After) {
				return Job{}, fail("grpc_change_requires_stop")
			}
		}
		if e := validateServices(configServices(g.state.Services, plan.After)); e != nil {
			return Job{}, e
		}
		if e := validatePrivateManagementChains(configServices(g.state.Services, plan.After), g.managementPort); e != nil {
			return Job{}, e
		}
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
	}
	if plan.Operation == "wol.configure" || observationOperation(plan.Operation) || plan.After.Network != nil || hasBackendAuthority(plan.After) {
		// A sync or failed private preflight may not increment config version.
		// Durable job identity, not an ephemeral plan deletion or caller key,
		// makes the approval single-use, including verified unknown outcomes.
		for _, old := range g.state.Jobs {
			if old.PlanID == plan.ID {
				return Job{}, fail("approval_consumed")
			}
		}
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 {
		return Job{}, fail("capacity")
	}
	if plan.Cancelled {
		return Job{}, fail("cancelled")
	}
	if !g.now().Before(plan.Expires) {
		return Job{}, fail("approval_expired")
	}
	if plan.Version != g.state.Version {
		return Job{}, fail("config_conflict")
	}
	reserveStop := false
	if !observationOperation(plan.Operation) {
		if g.state.Version >= configurationMaxVersion {
			return Job{}, fail("capacity")
		}
		if len(g.state.Snapshots) >= ordinarySnapshotLimit {
			after, ok := g.exactStopLocked(plan.After, plan.Operation)
			if !ok || plan.RestoreVersion != 0 || plan.Before == nil || digest(after) != plan.Digest || len(g.state.Snapshots) >= stopSnapshotLimit {
				return Job{}, fail("capacity")
			}
			before := copySpec(after)
			before.Enabled = true
			if digest(before) != digest(*plan.Before) {
				return Job{}, fail("config_conflict")
			}
			plan.After, reserveStop = after, true
		}
	}
	if e := g.backendDNSPlanActivationLocked(plan, ""); e != nil {
		return Job{}, e
	}
	if plan.After.Kind == "ddns" && g.ddnsUnknownLocked(plan.After.Name) {
		return Job{}, fail("ddns_reconcile_required")
	}
	var authStage *businessAuthStage
	if plan.After.HTTPAuth != nil && plan.After.Enabled {
		var e error
		authStage, e = g.businessAuthStageLocked(p, plan.businessAuthStage, plan.After.Name)
		if e != nil {
			return Job{}, e
		}
	}
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		return Job{}, e
	}
	j := Job{Operation: plan.Operation, RestoreVersion: plan.RestoreVersion, Service: plan.After.Name, PlanID: id, ID: NewID(), Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now(), Version: g.state.Version + 1}
	if plan.Operation == ddnsSyncOperation {
		j.Version = g.state.Version
	}
	if e := g.operationCapacity(plan, j, index); e != nil {
		return Job{}, e
	}
	if reserveStop {
		return g.executeReserveStopLocked(p, plan, j, index)
	}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	raiseStateFeatureSchema(&next)
	if e := g.writer.Save(next); e != nil {
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		// An intent has been durably saved. Fence this replacement's old
		// authority just as at the later save boundaries; pre-write validation
		// failures above remain side-effect free.
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
	g.cancelInvalidBackendPreflightsLocked()
	if plan.Operation == ddnsSyncOperation {
		status, code := runDDNSFixture(*plan.After.DDNS, j)
		return g.finishDDNSLocked(j, status, code, false)
	}
	var database *ipDatabase
	if plan.After.Kind == "ipdb" {
		database = g.ipdbPlans[id]
		if database != nil {
			if e := g.storeIPDatabase(database); e != nil {
				return g.finishFailure(j, plan, "ipdb_storage")
			}
		}
		if database == nil && plan.After.Enabled {
			var e error
			database, e = g.loadIPDatabase(plan.After)
			if e != nil {
				return g.finishFailure(j, plan, "ipdb_unavailable")
			}
		}
	}
	if plan.After.Kind != "webdav" && plan.After.Kind != "grpc" && plan.After.Kind != "static" && !isHTTPText(plan.After) && (plan.After.Network != nil || hasBackendAuthority(plan.After)) && plan.After.Enabled && httpAction(plan.After) != "redirect" {
		var e error
		if hasBackendAuthority(plan.After) {
			e = g.preflightBackendDNSLocked(p, plan, j.ID)
		} else {
			e = preflightTarget(plan.After)
		}
		if e != nil {
			if problem, ok := e.(*Error); ok && problem.Code == "outcome_unknown" {
				return Job{}, e
			}
			return g.finishFailure(j, plan, e.Error())
		}
	}
	if e := g.backendDNSPlanActivationLocked(plan, j.ID); e != nil {
		return g.finishFailure(j, plan, e.Error())
	}
	var added *forward
	old := g.forwards[plan.After.Name]
	if !isPassive(plan.After) && plan.After.Enabled && !(hasBackendAuthority(plan.After) && plan.Before != nil && plan.Before.Enabled) && (old == nil || old.address() != plan.After.Listen || !old.healthy()) {
		var e error
		added, e = g.prepareForward(plan.After, hasBackendAuthority(plan.After) && (plan.Before == nil || !plan.Before.Enabled))
		if e != nil {
			if plan.After.Kind == "static" {
				if problem, ok := e.(*Error); ok {
					return g.finishFailure(j, plan, problem.Code)
				}
			}
			return g.finishFailure(j, plan, "listen_failed")
		}
	}
	next = clone(g.state)
	next.Snapshots = append(next.Snapshots, ConfigSnapshot{Version: next.Version, Services: append([]Spec{}, next.Services...)})
	found := false
	for i, s := range next.Services {
		if s.Name == plan.After.Name {
			next.Services[i] = plan.After
			found = true
		}
	}
	if !found {
		next.Services = append(next.Services, plan.After)
	}
	if protectedFrontendServices(next.Services) {
		frontendGroupSchema(&next)
	}
	domainPatternSchema(&next)
	raiseStateFeatureSchema(&next)
	webdavRetireMissingSubjects(&next, plan.After, authStage)
	next.Version++
	// Persist desired state and running job before touching active configuration.
	if e := g.writer.Save(next); e != nil {
		if added != nil {
			added.close()
		}
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		if added != nil {
			added.close()
		}
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
	g.cancelInvalidBackendPreflightsLocked()
	if !plan.After.Enabled {
		delete(g.backendDNSFences, plan.After.Name)
	}
	g.cancelSTUNServiceLocked(plan.After.Name, "stun_config_changed")
	g.cancelWOLServiceLocked(plan.After.Name, "wol_config_changed")
	if old != nil && (added != nil || !plan.After.Enabled || isPassive(plan.After)) {
		old.close()
		delete(g.forwards, plan.After.Name)
	}
	if added != nil {
		g.forwards[plan.After.Name] = added
		added.start()
	} else if old != nil && plan.After.Enabled {
		old.setSpec(plan.After)
	}
	g.syncHTTPListenersLocked()
	g.runtime[plan.After.Name] = "stopped"
	if plan.After.Enabled {
		g.runtime[plan.After.Name] = desiredRuntime(plan.After)
	}
	delete(g.ipdbActive, plan.After.Name)
	if plan.After.Kind == "ipdb" && plan.After.Enabled {
		g.ipdbActive[plan.After.Name] = database
	}
	delete(g.ipdbPlans, id)
	g.refreshRuntimeLocked()
	next = clone(g.state)
	next.AppliedVersion = next.Version
	for _, s := range next.Services {
		want := desiredRuntime(s)
		if g.runtime[s.Name] != want {
			next.AppliedVersion = 0
		}
	}
	j.Status = "succeeded"
	for i := range next.Jobs {
		if next.Jobs[i].ID == j.ID {
			next.Jobs[i] = j
			break
		}
	}
	action := serviceKind(plan.After) + ".configure"
	if plan.Operation == "wol.configure" || plan.Operation == "ipdb.restore" || plan.Operation == "certificate.restore" {
		action = plan.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: p.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: plan.After.Name})
	if e := g.writer.Save(next); e != nil {
		g.fencePlan(next, plan)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	g.cloudflaredPruneLocked() // invalidate captured tunnel source authority before runtime publication
	if e := g.businessAuthExecuteLiveLocked(p, plan, authStage); e != nil {
		g.fenceExpiredBusinessApprovalLocked(plan)
		return g.finishFailure(j, plan, e.Error())
	}
	g.commitBusinessAuthLocked(p, plan.After, authStage)
	g.refreshBusinessAuthLocked()
	g.cancelInvalidBackendPreflightsLocked()
	return cloneJob(j), nil
}
