package core

import (
	"encoding/json"
	"strings"
	"time"
)

const stateMaxBytes = 8 << 20

// Reserve space for serialized mutations, at most four bounded asynchronous
// STUN/WoL completions and one admitted file initializer. Their combined actual
// encoding is bounded below before file admission. Uncertain I/O still fences.
const stateRecoveryReserve = 16 << 10

func stateCapacity(s diskState) error {
	if !configurationRecordsFit(s) {
		return fail("capacity")
	}
	b, e := json.Marshal(s)
	if e != nil || len(b) > stateMaxBytes-stateRecoveryReserve {
		return fail("storage_limit")
	}
	return nil
}

// Check every prospective durable phase BEFORE writing the running receipt.
// Snapshot amplification is significant even for valid bounded public PEM.
func (g *Gateway) operationCapacity(plan Plan, j Job, index string) error {
	if len(g.state.Snapshots) >= ordinarySnapshotLimit && !observationOperation(plan.Operation) {
		after, ok := g.exactStopLocked(plan.After, plan.Operation)
		if !ok || plan.RestoreVersion != 0 || digest(after) != plan.Digest || len(g.state.Snapshots) >= stopSnapshotLimit || g.state.Version >= configurationMaxVersion {
			return fail("capacity")
		}
		return reserveStopCapacity(reserveStopPending(g.state, plan, j, index), j)
	}
	running := clone(g.state)
	running.Jobs = append(running.Jobs, j)
	running.Keys[index] = j.ID
	raiseStateFeatureSchema(&running)
	if e := stateCapacity(running); e != nil {
		return e
	}
	if plan.Operation == wolSendOperation {
		return wolCompletionCapacity(running, j)
	}
	if observationOperation(plan.Operation) {
		terminal := clone(running)
		j.Status = "succeeded"
		j.Code = "ddns_fixture_unavailable" // fixed terminal bound
		if plan.Operation == stunProbeOperation {
			j.Code = "stun_redirect_unsupported"
			j.STUN = &STUNObservation{Scope: "loopback-only", Server: plan.After.STUN.Server, Transport: plan.After.STUN.Transport, Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: g.now(), ElapsedMS: 3000, Attempts: 3, Fingerprint: "absent"}
		}
		terminal.Jobs[len(terminal.Jobs)-1] = j
		terminal.Audit = append(terminal.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: plan.Operation, Digest: j.Digest, Status: j.Status, At: j.At, Service: j.Service})
		return stateCapacity(terminal)
	}
	desired := clone(running)
	desired.Snapshots = append(desired.Snapshots, ConfigSnapshot{Version: desired.Version, Services: append([]Spec{}, desired.Services...)})
	desired.Services = configServices(desired.Services, plan.After)
	raiseStateFeatureSchema(&desired)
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

// Four asynchronous workers share one reserve. Measure both terminal and restart
// recovery additions using a maximal timestamp before admitting any intent.
func wolCompletionCapacity(running diskState, j Job) error {
	base, e := json.Marshal(running)
	if e != nil {
		return fail("storage_limit")
	}
	for _, outcome := range []struct{ status, code string }{{"succeeded", "wol_socket_accepted"}, {"failed", "wol_platform_unsupported"}, {"unknown", "persistence_uncertain"}, {"unknown", "interrupted"}} {
		next := clone(running)
		terminal := cloneJob(j)
		terminal.Status = outcome.status
		terminal.Code = outcome.code
		next.Jobs[len(next.Jobs)-1] = terminal
		action := wolSendOperation
		if outcome.code == "interrupted" {
			action = "recovery"
		}
		next.Audit = append(next.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: outcome.status, At: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC), Service: j.Service})
		raw, e := json.Marshal(next)
		if e != nil || len(raw)-len(base) > stateRecoveryReserve/4 {
			return fail("storage_limit")
		}
		if e = stateCapacity(next); e != nil {
			return e
		}
	}
	return nil
}

// Completion reserve is shared, not reserved worker slots. Measure complete
// private disk images with all five mixtures of four maximum network records
// and this fifth non-service completion. Existing fields cancel in the delta;
// using the full encoders also includes escaping, separators and guard phase.
func fileInitializationReserve() (int, error) {
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	actor := strings.Repeat("\x00", 256)
	maximum := 0
	for wols := 0; wols <= 4; wols++ {
		init := Job{Operation: fileInitializeOperation, PlanID: strings.Repeat("a", 48), ID: strings.Repeat("b", 48), Actor: actor, Digest: strings.Repeat("c", 64), Status: "running", Version: wolMaxSafeInteger, At: at}
		guard := privateFilesGuard{1, "fs-" + strings.Repeat("d", 32), "initializing", init.PlanID, init.ID}
		base := diskState{State: State{Schema: privateFilesSchema, Version: wolMaxSafeInteger, AppliedVersion: wolMaxSafeInteger, Services: []Spec{}, Snapshots: []ConfigSnapshot{}, Jobs: []Job{init}, Audit: []Audit{}}, PrivateFiles: &guard, Keys: map[string]string{actor + ":k-" + strings.Repeat("e", 32): init.ID}}
		for i := 0; i < 4; i++ {
			j := Job{ID: strings.Repeat(string(rune('1'+i)), 48), PlanID: strings.Repeat(string(rune('1'+i)), 48), Actor: actor, Digest: strings.Repeat("b", 64), Status: "running", At: at, Service: strings.Repeat("s", 48), Version: wolMaxSafeInteger, Operation: stunProbeOperation}
			if i < wols {
				j.Operation = wolSendOperation
				c := WOLConfig{MAC: "02:11:22:33:44:55", InterfaceName: strings.Repeat("<", 63), SourceIPv4: "192.168.254.254", SubnetCIDR: "192.168.254.0/24", Mode: "directed-broadcast", DestinationIPv4: "192.168.254.255", Port: 65535}
				j.WOL = &WOLIntent{Ordinal: 10000, Review: WOLReview{Target: WOLTarget{Config: c, InterfaceIndex: 2147483647, PayloadBytes: 102, Datagrams: 1}, Frontier: WOLFrontier{Ordinal: 9999, UnknownCount: 9999, UnknownDigest: strings.Repeat("a", 64), LatestUnknownJobID: strings.Repeat("b", 48)}, UnknownAcknowledged: true}}
			}
			base.Jobs = append(base.Jobs, j)
		}
		raw, e := json.Marshal(base)
		if e != nil {
			return 0, e
		}
		// The four network additions are independent and additive. Choose the
		// largest actually encoded terminal/recovery outcome for each record, then
		// serialize that complete combined image for every initializer outcome.
		next := base
		next.Jobs = append([]Job{}, base.Jobs...)
		next.Audit = []Audit{}
		for i := 1; i < len(next.Jobs); i++ {
			largest := -1
			var terminal Job
			var audit Audit
			for _, outcome := range []struct{ status, code string }{{"succeeded", ""}, {"failed", "stun_redirect_unsupported"}, {"unknown", "persistence_uncertain"}, {"unknown", "interrupted"}} {
				j := base.Jobs[i]
				j.Status = outcome.status
				j.Code = outcome.code
				if j.Operation == wolSendOperation {
					if j.Status == "succeeded" {
						j.Code = "wol_socket_accepted"
					}
					if j.Status == "failed" {
						j.Code = "wol_platform_unsupported"
					}
				} else if j.Status == "succeeded" || j.Code == "persistence_uncertain" {
					j.STUN = &STUNObservation{Scope: "loopback-only", Server: "127.255.255.255:65535", Transport: "udp", Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: at, ElapsedMS: 9223372036854775807, Attempts: 3, Fingerprint: "absent"}
				}
				action := j.Operation
				if j.Code == "interrupted" {
					action = "recovery"
				}
				auditAt := at
				if j.Operation == stunProbeOperation || action == "recovery" {
					auditAt = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("maximum-offset", 14*60*60))
				}
				a := Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: auditAt, Service: j.Service}
				encoded, err := json.Marshal(struct {
					Job   Job
					Audit Audit
				}{j, a})
				if err != nil {
					return 0, err
				}
				if len(encoded) > largest {
					largest = len(encoded)
					terminal = j
					audit = a
				}
			}
			next.Jobs[i] = terminal
			next.Audit = append(next.Audit, audit)
		}
		for _, outcome := range []struct{ status, code string }{{"succeeded", ""}, {"unknown", "persistence_uncertain"}, {"unknown", "interrupted"}} {
			final := next
			final.Jobs = append([]Job{}, next.Jobs...)
			final.Audit = append([]Audit{}, next.Audit...)
			v := guard
			final.PrivateFiles = &v
			j := init
			j.Status = outcome.status
			j.Code = outcome.code
			final.Jobs[0] = j
			if j.Status == "succeeded" || j.Code == "persistence_uncertain" {
				v.Phase = "ready"
			}
			action := fileInitializeOperation
			if j.Code == "interrupted" {
				action = "recovery"
			}
			auditAt := at
			if action == "recovery" {
				auditAt = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("maximum-offset", 14*60*60))
			}
			final.Audit = append(final.Audit, Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: auditAt})
			encoded, err := json.Marshal(final)
			if err != nil {
				return 0, err
			}
			delta := len(encoded) - len(raw)
			if delta > maximum {
				maximum = delta
			}
		}
	}
	return maximum, nil
}
func fileInitializationCapacity(running diskState, j Job) error {
	if e := stateCapacity(running); e != nil {
		return e
	}
	if !validFileInitializationJob(j) || j.Status != "running" {
		return fail("storage_limit")
	}
	reserve, e := fileInitializationReserve()
	if e != nil || reserve > stateRecoveryReserve {
		return fail("storage_limit")
	}
	raw, e := json.Marshal(running)
	if e != nil || len(raw) > stateMaxBytes-reserve {
		return fail("storage_limit")
	}
	return nil
}
