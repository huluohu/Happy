//go:build linux && (happy_managed_stcp_helper || happy_managed_stcp_owner)

package frpingress

import "encoding/hex"

// A committed request can be recognized for restart only. It never yields a
// live drain receipt and can never make retirement actionable a second time.
func approvedStartRecord(p ordinaryProfile, r ordinaryRecord, target ordinaryService, request [32]byte, version uint64) (used, ok bool) {
	if version == 0 || request == ([32]byte{}) || len(r.Retired) != len(p.services) {
		return false, false
	}
	text := hex.EncodeToString(request[:])
	for i, service := range p.services {
		if service != target {
			continue
		}
		if r.Version == version && r.Retired[i] == "" {
			for _, prior := range r.Retired {
				if prior == text {
					return false, false
				}
			}
			return false, true
		}
		if r.Version == version+1 && r.Retired[i] == text {
			return true, true
		}
	}
	return false, false
}
