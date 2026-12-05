package core

import (
	"encoding/json"
	"time"
)

// Include every already admitted running receipt, not just this stop. Select
// each receipt's largest encoded completion/recovery pair independently, then
// measure their combined image. This is conservative and never spends the fixed
// recovery reserve or relies on a later compaction.
func reserveStopCapacity(pending diskState, stop Job) error {
	if err := stateCapacity(pending); err != nil {
		return err
	}
	projected := clone(pending)
	// Terminal and restart reconciliation may advance AppliedVersion across a
	// decimal-width boundary even though the desired version is already saved.
	projected.AppliedVersion = projected.Version
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("maximum-offset", 14*60*60))
	for i, original := range pending.Jobs {
		if original.Status != "running" {
			continue
		}
		largest := -1
		var selected Job
		var selectedAudit Audit
		for _, outcome := range []struct{ status, code string }{{"succeeded", ""}, {"failed", "stun_redirect_unsupported"}, {"unknown", "persistence_uncertain"}, {"unknown", "interrupted"}} {
			j := cloneJob(original)
			j.Status, j.Code = outcome.status, outcome.code
			if j.Operation == fileInitializeOperation && j.Status == "failed" {
				continue
			}
			if j.Operation == wolSendOperation {
				if j.Status == "succeeded" {
					j.Code = "wol_socket_accepted"
				}
				if j.Status == "failed" {
					j.Code = "wol_platform_unsupported"
				}
			}
			if j.Operation == stunProbeOperation && j.Status == "succeeded" {
				j.STUN = &STUNObservation{Scope: "loopback-only", Server: "127.255.255.255:65535", Transport: "udp", Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: at, ElapsedMS: 9223372036854775807, Attempts: 3, Fingerprint: "absent"}
			}
			action := j.Operation
			if j.ID == stop.ID {
				action = "service.configure"
				for _, s := range pending.Services {
					if s.Name == j.Service {
						action = serviceKind(s) + ".configure"
						break
					}
				}
				if j.Operation != "" {
					action = j.Operation
				}
			}
			if action == "" {
				action = "service.configure"
			}
			if j.Code == "interrupted" {
				action = "recovery"
			}
			a := Audit{JobID: j.ID, Actor: j.Actor, Action: action, Digest: j.Digest, Status: j.Status, At: at, Service: j.Service}
			raw, err := json.Marshal(struct {
				Job   Job
				Audit Audit
			}{j, a})
			if err != nil {
				return fail("storage_limit")
			}
			if len(raw) > largest {
				largest, selected, selectedAudit = len(raw), j, a
			}
		}
		projected.Jobs[i] = selected
		projected.Audit = append(projected.Audit, selectedAudit)
	}
	return stateCapacity(projected)
}
