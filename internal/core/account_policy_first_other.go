//go:build !linux

package core

// Only the Linux descriptor/mount-bound writer is qualified.
func InstallFirstAccountPolicy(_, _, _, _ string) error {
	return fail("first_password_policy_unavailable")
}
