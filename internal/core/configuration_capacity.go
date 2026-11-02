package core

import (
	"encoding/json"
	"strings"
)

const stateMaxBytes = 8 << 20

// Reserve space for serialized mutations and at most four bounded asynchronous
// STUN completions/recovery records. Actual uncertain I/O still fences.
const stateRecoveryReserve = 16 << 10

func stateCapacity(s diskState) error {
	b, e := json.Marshal(s)
	if e != nil || len(b) > stateMaxBytes-stateRecoveryReserve {
		return fail("storage_limit")
	}
	return nil
}

// Check every prospective durable phase BEFORE writing the running receipt.
// Snapshot amplification is significant even for valid bounded public PEM.
func (g *Gateway) operationCapacity(plan Plan, j Job, index string) error {
	running := clone(g.state)
	running.Jobs = append(running.Jobs, j)
	running.Keys[index] = j.ID
	if e := stateCapacity(running); e != nil {
		return e
	}
	if observationOperation(plan.Operation) {
		terminal := clone(running)
		j.Status = "succeeded"
		j.Code = "ddns_fixture_unavailable" // fixed terminal bound
		if plan.Operation == stunProbeOperation {
			j.Code = "stun_redirect_unsupported"
			j.STUN = &STUNObservation{Scope: "loopback-only", Server: plan.After.STUN.Server, Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: g.now(), ElapsedMS: 3000, Attempts: 3, Fingerprint: "absent"}
		}
		terminal.Jobs[len(terminal.Jobs)-1] = j
		terminal.Audit = append(terminal.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: plan.Operation, Digest: j.Digest, Status: j.Status, At: j.At, Service: j.Service})
		return stateCapacity(terminal)
	}
	desired := clone(running)
	desired.Snapshots = append(desired.Snapshots, ConfigSnapshot{Version: desired.Version, Services: append([]Spec{}, desired.Services...)})
	desired.Services = configServices(desired.Services, plan.After)
	desired.Version++
	if e := stateCapacity(desired); e != nil {
		return e
	}
	j.Status = "succeeded"
	desired.Jobs[len(desired.Jobs)-1] = j
	desired.AppliedVersion = desired.Version
	action := serviceKind(plan.After) + ".configure"
	if plan.Operation != "" {
		action = plan.Operation
	}
	desired.Audit = append(desired.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: j.At, Service: j.Service})
	return stateCapacity(desired)
}
func (g *Gateway) previewCapacity(plan Plan) error {
	j := Job{Operation: plan.Operation, RestoreVersion: plan.RestoreVersion, Service: plan.After.Name, PlanID: plan.ID, ID: strings.Repeat("x", 48), Actor: plan.Actor, Digest: plan.Digest, Status: "running", At: g.now(), Version: g.state.Version + 1}
	return g.operationCapacity(plan, j, plan.Actor+":"+strings.Repeat("k", 128))
}
