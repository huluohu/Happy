package core

import (
	"io"
	"os"
	"slices"
)

// ReadNativeSMBTarget accepts one literal local account from a pipe, not
// from command arguments, a redirected regular file or the management API.
func ReadNativeSMBTarget(input *os.File) (string, bool) {
	info, err := input.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(input, 34))
	defer clear(raw)
	if err != nil || len(raw) < 2 || len(raw) > 33 || raw[len(raw)-1] != '\n' {
		return "", false
	}
	name := string(raw[:len(raw)-1])
	if !ValidNativeSMBAccount(name) {
		return "", false
	}
	return name, true
}

// The caller retains the original admitted profile and its credential
// observation. Never mutate the live roster, not even its backing array.
func (a NativeSMBAdmission) addSuspension(version int, prior []string, target string) ([]string, bool) {
	if !a.active[target] || a.Count() < 2 || !validNativeSMBSuspension(version, prior) {
		return nil, false
	}
	assigned := make(map[string]bool, a.Count()+len(prior))
	for name := range a.active {
		assigned[name] = true
	}
	for _, name := range prior {
		if assigned[name] {
			return nil, false
		}
		assigned[name] = true
	}
	names := append(slices.Clone(prior), target)
	next, ok := NewNativeSMBAdmission(2, names, assigned)
	if !ok || next.Count() != a.Count()-1 || next.active[target] {
		return nil, false
	}
	for name := range a.active {
		if name != target && !next.active[name] {
			return nil, false
		}
	}
	return names, true
}
