package core

import "time"

const ordinarySnapshotLimit = 128
const stopSnapshotLimit = 256
const configurationMaxVersion = 9007199254740991

// Normalize only defaults already used by the corresponding runtime. In
// particular, do not discard host/path/ACL/credential or content references.
func canonicalStopSpec(s Spec) Spec {
	s = copySpec(s)
	if s.Kind == "" {
		s.Kind = "tcp"
	}
	if s.Kind == "tcp" {
		s.TCPMaxConnections = tcpLimit(s)
		s.TCPIdleSeconds = int(tcpIdle(s) / time.Second)
	}
	if s.Kind == "http" {
		s.HTTPAction = httpAction(s)
		s.HTTPForwardHeaders = forwardingMode(s)
		if s.HTTPAction == "proxy" && s.UpstreamScheme == "" {
			s.UpstreamScheme = "http"
		}
	}
	if s.Kind == "udp" {
		if s.UDPIdleSeconds == 0 {
			s.UDPIdleSeconds = int(udpIdle(s) / time.Second)
		}
		if s.UDPMaxSessions == 0 {
			s.UDPMaxSessions = udpLimit(s)
		}
	}
	if s.WebSocket && s.WebSocketMaxSeconds == 0 {
		s.WebSocketMaxSeconds = int(websocketLifetime(s) / time.Second)
	}
	return s
}

func exactStopAfter(before, request Spec) (Spec, bool) {
	if !before.Enabled || request.Enabled {
		return Spec{}, false
	}
	if before.Kind == "static" && request.SiteDigest == "" {
		request.SiteDigest = before.SiteDigest
	}
	request.Enabled = true
	if digest(canonicalStopSpec(before)) != digest(canonicalStopSpec(request)) {
		return Spec{}, false
	}
	after := copySpec(before)
	after.Enabled = false
	return after, true
}
func stopOperation(operation string) bool { return operation == "" || operation == "wol.configure" }
func (g *Gateway) exactStopLocked(request Spec, operation string) (Spec, bool) {
	if !stopOperation(operation) {
		return Spec{}, false
	}
	for _, before := range g.state.Services {
		if before.Name == request.Name {
			return exactStopAfter(before, request)
		}
	}
	return Spec{}, false
}

// Tail transitions have no schema marker: every retained full pre-change image
// itself proves one exact true-to-false transition to the next ordered image.
// Ordinary snapshots deliberately have no new consecutive-version requirement.
func configurationHistoryValid(s diskState) bool {
	if s.Version > configurationMaxVersion || s.AppliedVersion > s.Version || len(s.Snapshots) > stopSnapshotLimit || validateServices(s.Services) != nil || !configurationRecordsFit(s) {
		return false
	}
	for i, old := range s.Snapshots {
		if old.Version > configurationMaxVersion || validateServices(old.Services) != nil {
			return false
		}
		if i < ordinarySnapshotLimit {
			continue
		}
		next, version := s.Services, s.Version
		if i+1 < len(s.Snapshots) {
			next, version = s.Snapshots[i+1].Services, s.Snapshots[i+1].Version
		}
		if old.Version >= configurationMaxVersion || version != old.Version+1 || len(old.Services) != len(next) {
			return false
		}
		changed := 0
		for j, before := range old.Services {
			after := next[j]
			if digest(before) == digest(after) {
				continue
			}
			if !before.Enabled || after.Enabled {
				return false
			}
			after.Enabled = true
			if digest(before) != digest(after) {
				return false
			}
			changed++
		}
		if changed != 1 {
			return false
		}
	}
	return true
}

func configurationRecordsFit(s diskState) bool {
	if len(s.Jobs) > 10000 || len(s.Keys) > 10000 || len(s.Audit) > 20000 {
		return false
	}
	pending := 0
	for _, j := range s.Jobs {
		if j.Status == "running" {
			pending++
		}
	}
	return len(s.Audit)+pending <= 20000
}

func reserveStopPending(state diskState, plan Plan, j Job, index string) diskState {
	next := clone(state)
	next.Jobs = append(next.Jobs, j)
	next.Keys[index] = j.ID
	next.Snapshots = append(next.Snapshots, ConfigSnapshot{Version: next.Version, Services: next.Services})
	next.Services = configServices(next.Services, plan.After)
	next.Version++
	raiseStateFeatureSchema(&next)
	return next
}

func (g *Gateway) stopReservedRuntimeLocked(p Principal, plan Plan) {
	delete(g.backendDNSFences, plan.After.Name)
	g.cancelSTUNServiceLocked(plan.After.Name, "stun_config_changed")
	g.cancelWOLServiceLocked(plan.After.Name, "wol_config_changed")
	if old := g.forwards[plan.After.Name]; old != nil {
		old.close()
		delete(g.forwards, plan.After.Name)
	}
	g.syncHTTPListenersLocked()
	g.runtime[plan.After.Name] = "stopped"
	if plan.After.Kind == "grpc" && g.state.WriteBlocked {
		// An uncertain reserved stop is fenced, not a confirmed stop receipt.
		g.runtime[plan.After.Name] = "failed"
	}
	delete(g.ipdbActive, plan.After.Name)
	delete(g.ipdbPlans, plan.ID)
	g.commitBusinessAuthLocked(p, plan.After, nil)
	g.refreshBusinessAuthLocked()
	g.cancelInvalidBackendPreflightsLocked()
	g.refreshRuntimeLocked()
}
func (g *Gateway) executeReserveStopLocked(p Principal, plan Plan, j Job, index string) (Job, error) {
	next := reserveStopPending(g.state, plan, j, index)
	if err := reserveStopCapacity(next, j); err != nil {
		return Job{}, err
	}
	uncertain := func(image diskState) (Job, error) {
		g.fencePlan(image, plan)
		// Generic uncertainty fences protect special HTTP/DNS lifetimes, but do
		// not close every ordinary TCP/UDP/plain-HTTP forward. Stop this owner too.
		g.stopReservedRuntimeLocked(p, plan)
		g.state.AppliedVersion = 0
		return Job{}, fail("outcome_unknown")
	}
	if err := g.writer.Save(next); err != nil {
		return uncertain(next)
	}
	g.state = next
	g.stopReservedRuntimeLocked(p, plan)
	next = clone(g.state)
	next.AppliedVersion = next.Version
	for _, s := range next.Services {
		if g.runtime[s.Name] != desiredRuntime(s) {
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
	if plan.Operation != "" {
		action = plan.Operation
	}
	next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: g.now(), Service: j.Service})
	if err := g.writer.Save(next); err != nil {
		return uncertain(next)
	}
	g.state = next
	return cloneJob(j), nil
}
