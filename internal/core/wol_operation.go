package core

import (
	"context"
	"encoding/json"
	"happy.local/happy/internal/wolwire"
	"reflect"
	"time"
)

type wolRun struct {
	cancel    context.CancelFunc
	principal Principal
	plan      Plan
	job       Job
	reason    string
}

func (g *Gateway) wolPolicyLocked() wolwire.Policy {
	return wolwire.Policy{ManagementNetwork: g.managementNetwork, ManagementPort: g.managementPort, PrivateNetworkBlocked: g.privateNetworkBlocked}
}
func (g *Gateway) wolSpecLocked(name string) (Spec, error) {
	if !namePattern.MatchString(name) {
		return Spec{}, fail("wol_invalid")
	}
	for _, s := range g.state.Services {
		if s.Name == name && s.Kind == "wol" {
			return copySpec(s), nil
		}
	}
	return Spec{}, fail("wol_unavailable")
}
func wolCapabilityReason(e error) string {
	if e != nil {
		switch e.Error() {
		case "wol_platform_unsupported":
			return "platform_unsupported"
		case "wol_network_blocked":
			return "network_policy_blocked"
		case "wol_interface_limit":
			return "interface_limit"
		}
	}
	return "interface_unavailable"
}
func wolInventoryError(e error) error {
	if e != nil {
		switch e.Error() {
		case "wol_platform_unsupported", "wol_network_blocked", "wol_interface_limit", "wol_interface_changed":
			return fail(e.Error())
		}
	}
	return fail("wol_interface_unavailable")
}
func (g *Gateway) WOLInterfaces(p Principal) (WOLInterfaceResponse, error) {
	empty := WOLInterfaceResponse{Interfaces: []WOLInterface{}}
	g.mu.Lock()
	if e := g.wolOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return empty, e
	}
	policy := g.wolPolicyLocked()
	g.mu.Unlock()
	inventory, e := g.wolAdapter.Interfaces()
	g.mu.Lock()
	defer g.mu.Unlock()
	if auth := g.wolOwnerLocked(p); auth != nil {
		return empty, auth
	}
	if e != nil {
		empty.Reason = wolCapabilityReason(e)
		return empty, nil
	}
	rows, e := wolwire.EligibleInterfaces(inventory, policy)
	if e != nil {
		empty.Reason = wolCapabilityReason(e)
		return empty, nil
	}
	for _, r := range rows {
		empty.Interfaces = append(empty.Interfaces, WOLInterface{Index: r.Index, Name: r.Name, SourceIPv4: r.SourceIPv4, SubnetCIDR: r.SubnetCIDR, CanUnicast: r.CanUnicast, CanBroadcast: r.CanBroadcast})
	}
	if len(rows) == 0 {
		empty.Reason = "no_suitable_interface"
	} else {
		empty.Available = true
	}
	return empty, nil
}
func (g *Gateway) PreviewWOLSend(p Principal, name, ackID string) (Plan, error) {
	g.mu.Lock()
	if e := g.wolOwnerLocked(p); e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	s, e := g.wolSpecLocked(name)
	if e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	if !s.Enabled {
		g.mu.Unlock()
		return Plan{}, fail("wol_disabled")
	}
	f, e := wolFrontier(g.state.Jobs, s.WOL.MAC)
	if e != nil {
		g.mu.Unlock()
		return Plan{}, e
	}
	if g.wolRunningMACLocked(s.WOL.MAC) {
		g.mu.Unlock()
		return Plan{}, fail("wol_busy")
	}
	version, identityVersion, policy := g.state.Version, g.state.Identity.Version(), g.wolPolicyLocked()
	if identityVersion == 0 || identityVersion > wolMaxSafeInteger || version > wolMaxSafeInteger {
		g.mu.Unlock()
		return Plan{}, fail("wol_receipt_invalid")
	}
	expires := g.now().Add(2 * time.Minute).UTC()
	if ackID != "" && f.UnknownCount == 0 {
		g.mu.Unlock()
		return Plan{}, fail("wol_ack_stale")
	}
	if ackID != "" {
		stage, e := g.wolAcknowledgmentLocked(p, ackID, s.WOL.MAC, f)
		if e != nil {
			g.mu.Unlock()
			return Plan{}, e
		}
		if stage.Expires.Before(expires) {
			expires = stage.Expires
		}
	} else if f.UnknownCount > 0 {
		g.mu.Unlock()
		return Plan{}, fail("wol_ack_required")
	}
	g.mu.Unlock()
	inventory, e := g.wolAdapter.Interfaces()
	if e != nil {
		return Plan{}, wolInventoryError(e)
	}
	rows, e := wolwire.EligibleInterfaces(inventory, policy)
	if e != nil {
		return Plan{}, wolInventoryError(e)
	}
	target := WOLTarget{Config: *s.WOL, PayloadBytes: 102, Datagrams: 1}
	for _, r := range rows {
		if r.Name == s.WOL.InterfaceName && r.SourceIPv4 == s.WOL.SourceIPv4 && r.SubnetCIDR == s.WOL.SubnetCIDR {
			target.InterfaceIndex = r.Index
			break
		}
	}
	if target.InterfaceIndex == 0 {
		return Plan{}, fail("wol_interface_changed")
	}
	if e = wolwire.ValidateTarget(target.wire(), inventory, policy); e != nil {
		return Plan{}, wolInventoryError(e)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.wolOwnerLocked(p); e != nil {
		return Plan{}, e
	}
	if identityVersion != g.state.Identity.Version() {
		return Plan{}, fail("approval_binding")
	}
	current, e := g.wolSpecLocked(name)
	if e != nil || version != g.state.Version || digest(current) != digest(s) {
		return Plan{}, fail("config_conflict")
	}
	nowFrontier, e := wolFrontier(g.state.Jobs, s.WOL.MAC)
	if e != nil {
		return Plan{}, e
	}
	if nowFrontier != f {
		return Plan{}, fail("wol_frontier_conflict")
	}
	if g.wolRunningMACLocked(s.WOL.MAC) {
		return Plan{}, fail("wol_busy")
	}
	if ackID != "" {
		if _, e = g.wolAcknowledgmentLocked(p, ackID, s.WOL.MAC, f); e != nil {
			return Plan{}, e
		}
	}
	if !g.now().Before(expires) {
		return Plan{}, fail("approval_expired")
	}
	for id, plan := range g.plans {
		if !g.now().Before(plan.Expires) {
			g.cancelBackendPreflightLocked(id)
			delete(g.plans, id)
			delete(g.ipdbPlans, id)
		}
	}
	if len(g.plans) >= 256 || len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 || f.Ordinal >= 10000 {
		return Plan{}, fail("capacity")
	}
	before := copySpec(s)
	review := WOLReview{Target: target, Frontier: f, UnknownAcknowledged: ackID != ""}
	plan := Plan{WOL: &review, authority: p.authority, Actor: p.Actor, Session: p.Session, IdentityEpoch: p.IdentityEpoch, AuthVersion: p.AuthVersion, IdentityVersion: identityVersion, Operation: wolSendOperation, ID: NewID(), Version: version, Before: &before, After: copySpec(s), Expires: expires, Digest: digest(s)}
	j := g.wolIntent(plan, p, NewID(), NewID())
	if e = g.operationCapacity(plan, j, p.Actor+":"+string(make([]byte, 128))); e != nil {
		return Plan{}, e
	}
	if raw, e := json.Marshal(plan); e != nil || len(raw) > 16<<10 {
		return Plan{}, fail("wol_receipt_invalid")
	}
	stored := plan
	stored.After = copySpec(s)
	c := copySpec(before)
	stored.Before = &c
	r := review
	stored.WOL = &r
	g.plans[plan.ID] = stored
	if ackID != "" {
		delete(g.wolStages, ackID)
	}
	return plan, nil
}
func (g *Gateway) wolIntent(plan Plan, p Principal, id, key string) Job {
	return Job{Operation: wolSendOperation, Service: plan.After.Name, PlanID: plan.ID, ID: id, Actor: p.Actor, Key: key, Digest: plan.Digest, Status: "running", At: g.now().UTC(), Version: plan.Version, WOL: &WOLIntent{Review: *plan.WOL, Ordinal: plan.WOL.Frontier.Ordinal + 1}}
}
func (g *Gateway) ExecuteWOLSend(p Principal, id, key string) (Job, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.wolOwnerLocked(p); e != nil {
		return Job{}, e
	}
	if len(key) < 3 || len(key) > 128 {
		return Job{}, fail("invalid_key")
	}
	index := p.Actor + ":" + key
	if jid, ok := g.state.Keys[index]; ok {
		for _, j := range g.state.Jobs {
			if j.ID == jid {
				if !auditAccess(p, j.Service) {
					return Job{}, fail("forbidden")
				}
				if j.PlanID != id || j.Operation != wolSendOperation {
					return Job{}, fail("idempotency_conflict")
				}
				return g.publicWOLJob(j)
			}
		}
		return Job{}, fail("wol_receipt_invalid")
	}
	plan, ok := g.plans[id]
	if !ok {
		return Job{}, fail("plan_missing")
	}
	if plan.Operation != wolSendOperation || plan.WOL == nil {
		return Job{}, fail("typed_operation_required")
	}
	if !g.planIdentityMatchesLocked(p, plan) {
		return Job{}, fail("approval_binding")
	}
	for _, j := range g.state.Jobs {
		if j.PlanID == id {
			return Job{}, fail("approval_consumed")
		}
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
	spec, e := g.wolSpecLocked(plan.After.Name)
	if e != nil {
		return Job{}, e
	}
	if !spec.Enabled {
		return Job{}, fail("wol_disabled")
	}
	if digest(spec) != plan.Digest {
		return Job{}, fail("config_conflict")
	}
	f, e := wolFrontier(g.state.Jobs, spec.WOL.MAC)
	if e != nil {
		return Job{}, e
	}
	if f != plan.WOL.Frontier {
		return Job{}, fail("wol_frontier_conflict")
	}
	if len(g.stunActive)+len(g.wolActive) >= 4 || g.wolRunningMACLocked(spec.WOL.MAC) {
		return Job{}, fail("wol_busy")
	}
	if len(g.state.Jobs) >= 10000 || len(g.state.Keys) >= 10000 || f.Ordinal >= 10000 {
		return Job{}, fail("capacity")
	}
	j := g.wolIntent(plan, p, NewID(), key)
	if !validWOLJob(j) {
		return Job{}, fail("wol_receipt_invalid")
	}
	if e = g.operationCapacity(plan, j, index); e != nil {
		return Job{}, e
	}
	next := clone(g.state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	raiseStateFeatureSchema(&next)
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return Job{}, fail("outcome_unknown")
	}
	g.state = next
	ctx, cancel := context.WithCancel(context.Background())
	run := &wolRun{cancel: cancel, principal: p, plan: plan, job: cloneJob(j)}
	g.wolActive[j.ID] = run
	g.wolWorkers.Add(1)
	go g.runWOL(ctx, run)
	return g.publicWOLJob(j)
}
func (g *Gateway) wolGuardLocked(ctx context.Context, run *wolRun) string {
	if g.closed || g.state.WriteBlocked || ctx.Err() != nil {
		if run.reason != "" {
			return run.reason
		}
		return "wol_cancelled"
	}
	if g.wolOwnerLocked(run.principal) != nil || !g.planIdentityMatchesLocked(run.principal, run.plan) {
		return "wol_authority_changed"
	}
	if run.plan.Version != g.state.Version {
		return "wol_config_changed"
	}
	s, e := g.wolSpecLocked(run.job.Service)
	if e != nil || !s.Enabled || digest(s) != run.plan.Digest {
		return "wol_config_changed"
	}
	if !g.now().Before(run.plan.Expires) {
		return "wol_approval_expired"
	}
	if plan, ok := g.plans[run.plan.ID]; !ok || plan.Cancelled {
		return "wol_cancelled"
	}
	found := false
	prior := make([]Job, 0, len(g.state.Jobs))
	for _, j := range g.state.Jobs {
		if j.ID == run.job.ID {
			if j.Operation != wolSendOperation || j.Code != "" || g.state.Keys[run.principal.Actor+":"+run.job.Key] != j.ID || !reflect.DeepEqual(j.WOL, run.job.WOL) || j.Status != "running" || j.PlanID != run.job.PlanID || j.Version != run.job.Version || j.Digest != run.job.Digest || j.Service != run.job.Service || j.Actor != run.job.Actor || !j.At.Equal(run.job.At) {
				return "wol_frontier_conflict"
			}
			found = true
		} else {
			prior = append(prior, j)
		}
	}
	if !found {
		return "wol_frontier_conflict"
	}
	f, e := wolFrontier(prior, s.WOL.MAC)
	if e != nil || f != run.job.WOL.Review.Frontier {
		return "wol_frontier_conflict"
	}
	full, e := wolFrontier(g.state.Jobs, s.WOL.MAC)
	if e != nil || full.Ordinal != run.job.WOL.Ordinal {
		return "wol_frontier_conflict"
	}
	inventory, e := g.wolAdapter.Interfaces()
	if e != nil {
		switch e.Error() {
		case "wol_platform_unsupported":
			return e.Error()
		default:
			return "wol_interface_changed"
		}
	}
	if e = wolwire.ValidateTarget(run.job.WOL.Review.Target.wire(), inventory, g.wolPolicyLocked()); e != nil {
		if e.Error() == "wol_network_blocked" {
			return e.Error()
		}
		return "wol_interface_changed"
	}

	// Metadata enumeration is read-only but may take time. The mutex cannot stop
	// either absolute approval expiry or absolute session expiry while it runs.
	if g.wolOwnerLocked(run.principal) != nil {
		return "wol_authority_changed"
	}
	if !g.now().Before(run.plan.Expires) {
		return "wol_approval_expired"
	}
	return ""
}
func (g *Gateway) runWOL(ctx context.Context, run *wolRun) {
	defer g.wolWorkers.Done()
	defer run.cancel()
	result := wolwire.SendResult{Disposition: wolwire.NotInvoked, Code: "wol_prepare_failed"}
	packet, e := wolwire.MagicPacket(run.job.WOL.Review.Target.Config.MAC)
	var sender wolwire.PreparedSender
	if e == nil {
		sender, e = g.wolAdapter.Prepare(ctx, run.job.WOL.Review.Target.wire(), packet)
	}
	if e != nil {
		switch e.Error() {
		case "wol_cancelled", "wol_deadline", "wol_platform_unsupported", "wol_prepare_failed":
			result.Code = e.Error()
		}
	} else if sender != nil {
		g.mu.Lock()
		code := g.wolGuardLocked(ctx, run)
		if code != "" {
			result.Code = code
		} else {
			deadline := time.Now().Add(250 * time.Millisecond)
			if run.plan.Expires.Before(deadline) {
				deadline = run.plan.Expires
			}
			if run.principal.authority.expires.Before(deadline) {
				deadline = run.principal.authority.expires
			}
			result = sender.WriteOnce(deadline)
		}
		g.mu.Unlock()
	}
	if sender != nil {
		_ = sender.Close()
	} // Cleanup cannot retract an invocation or acceptance.
	g.mu.Lock()
	defer g.mu.Unlock()
	defer delete(g.wolActive, run.job.ID)
	if g.state.WriteBlocked {
		g.quarantineWOLLocked()
		return
	}
	terminal := cloneJob(run.job)
	terminal.Status = "unknown"
	terminal.Code = "wol_send_unknown"
	if result.Disposition == wolwire.Accepted102 && result.Code == "" {
		terminal.Status = "succeeded"
		terminal.Code = "wol_socket_accepted"
	} else if result.Disposition == wolwire.NotInvoked && validWOLNotSent(result.Code) {
		terminal.Status = "failed"
		terminal.Code = result.Code
	}
	// Replace our own receipt before strict cloning. Even a failed own-record
	// guard must retain the original durable intent and the observed outcome.
	next := g.state
	next.Jobs = append([]Job(nil), g.state.Jobs...)
	found := false
	for i := range next.Jobs {
		if next.Jobs[i].ID == terminal.ID {
			next.Jobs[i] = terminal
			found = true
			break
		}
	}
	if !found {
		return
	}
	next = clone(next)
	next.Audit = append(next.Audit, Audit{JobID: terminal.ID, Actor: terminal.Actor, Action: wolSendOperation, Digest: terminal.Digest, Status: terminal.Status, At: g.now().UTC(), Service: terminal.Service})
	if e = g.writer.Save(next); e != nil {
		g.fence(next)
		return
	}
	g.state = next
}
func (g *Gateway) publicWOLJob(j Job) (Job, error) {
	if !validWOLJob(j) {
		return Job{}, fail("wol_receipt_invalid")
	}
	j = cloneJob(j)
	j.Key = ""
	j.Actor = g.pseudonym("actor", j.Actor)
	return j, nil
}
func (g *Gateway) cancelAllWOLLocked(reason string) {
	for _, r := range g.wolActive {
		r.reason = reason
		r.cancel()
	}
}
func (g *Gateway) cancelWOLServiceLocked(service, reason string) {
	for _, r := range g.wolActive {
		if r.job.Service == service {
			r.reason = reason
			r.cancel()
		}
	}
}
func (g *Gateway) quarantineWOLLocked() {
	g.cancelAllWOLLocked("wol_cancelled")
	clear(g.wolStages)
	for i := range g.state.Jobs {
		j := &g.state.Jobs[i]
		if j.Operation == wolSendOperation && j.Status == "running" {
			j.Status = "unknown"
			j.Code = "persistence_uncertain"
		}
	}
}
func (g *Gateway) CancelWOLSend(p Principal, id string) (WOLCancelResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.wolOwnerLocked(p); e != nil {
		return WOLCancelResult{}, e
	}
	for _, j := range g.state.Jobs {
		if j.ID == id && j.Operation == wolSendOperation {
			if !auditAccess(p, j.Service) {
				return WOLCancelResult{}, fail("forbidden")
			}
			r := WOLCancelResult{JobID: id}
			if run := g.wolActive[id]; run != nil {
				run.reason = "wol_cancelled"
				run.cancel()
				r.CancelRequested = true
			}
			return r, nil
		}
	}
	return WOLCancelResult{}, fail("wol_unavailable")
}
