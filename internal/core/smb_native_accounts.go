package core

import "regexp"

var smbPreviewUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidNativeSMBAccount is the exact local profile spelling, not a display name.
func ValidNativeSMBAccount(user string) bool {
	return smbPreviewUser.MatchString(user) && user != "root" && user != "nobody" && user != "guest"
}

// These are versions of the private, operator-supplied startup profile,
// independent of the Happy state schema. V1 never carries a deny list.
func validNativeSMBSuspension(version int, suspended []string) bool {
	if version == 1 {
		return suspended == nil
	}
	if version != 2 || len(suspended) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, name := range suspended {
		if !ValidNativeSMBAccount(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

// NativeSMBAdmission contains only the accepted names, never credentials.
// The zero value registers nobody. Share ACLs are deliberately not changed.
type NativeSMBAdmission struct{ active map[string]bool }

// NewNativeSMBAdmission binds every suspension to the complete credential
// roster. A stale name or removing every account is not a usable deployment.
func NewNativeSMBAdmission(version int, suspended []string, assigned map[string]bool) (NativeSMBAdmission, bool) {
	if !validNativeSMBSuspension(version, suspended) || len(suspended) >= len(assigned) {
		return NativeSMBAdmission{}, false
	}
	active := make(map[string]bool, len(assigned))
	for name, approved := range assigned {
		if !approved || !ValidNativeSMBAccount(name) {
			return NativeSMBAdmission{}, false
		}
		active[name] = true
	}
	for _, name := range suspended {
		if !active[name] {
			return NativeSMBAdmission{}, false
		}
		delete(active, name)
	}
	return NativeSMBAdmission{active}, true
}

func (a NativeSMBAdmission) Count() int { return len(a.active) }

// Register is used at startup only, before any transport can authenticate.
func (a NativeSMBAdmission) Register(add func(string, string), name, password string) {
	if a.active[name] {
		add(name, password)
	}
}
