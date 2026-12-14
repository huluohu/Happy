//go:build !linux

package core

func (*NativeSMBStartup) StageSuspension(NativeSMBProfile, string, string, string, NativeSMBAdmission, func() bool) error {
	return fail("smb_stage_unavailable")
}

func (*NativeSMBStartup) StageDedicated(NativeSMBProfile, string, string, func() bool) error {
	return fail("smb_stage_unavailable")
}

func (*NativeSMBStartup) DedicatedCandidateMatches(NativeSMBProfile, string, *NativeSMBStartup, NativeSMBProfile, string) bool {
	return false
}
