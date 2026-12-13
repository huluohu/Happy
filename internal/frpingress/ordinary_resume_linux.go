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

// This decision belongs to one reviewed launch, not to reusable approved.json.
// Zero is not a default. Neither mode may follow a different ledger at startup.
type managedStartMode byte

const (
	startEnrolled managedStartMode = 1
	startResume   managedStartMode = 2
)

func reviewedStartMode(status string) managedStartMode {
	switch status {
	case "enrolled":
		return startEnrolled
	case "resume":
		return startResume
	}
	return 0
}

func (mode managedStartMode) valid() bool {
	return mode == startEnrolled || mode == startResume
}

func (mode managedStartMode) accepts(p ordinaryProfile, r ordinaryRecord, target ordinaryService, request [32]byte, version uint64) bool {
	used, ok := approvedStartRecord(p, r, target, request, version)
	return ok && mode.valid() && used == (mode == startResume)
}
