//go:build !linux

package core

import "happy.local/happy/internal/acmeissuer"

func StageManagementTLS(_, _, _, _ string) (string, error) {
	return "", fail("tls_deploy_linux_only")
}

func StageDueManagementTLS(_, _, _, _, _ string) (bool, error) {
	return false, fail("tls_deploy_linux_only")
}

func StageDueManagementTLSChain(_, _, _, _, _ string) (bool, error) {
	return false, fail("tls_deploy_linux_only")
}

func stageVerifiedManagementRenewal(_, _, _ string, _ acmeissuer.VerifiedRenewal) (bool, error) {
	return false, fail("tls_deploy_linux_only")
}

func stageVerifiedColdManagementRenewal(_, _, _ string, _ acmeissuer.VerifiedRenewal) (bool, error) {
	return false, fail("tls_deploy_linux_only")
}

func stageRecoveredManagementCertificate(_, _, _ string, _ acmeissuer.Result, _ func([32]byte) bool) error {
	return fail("tls_deploy_linux_only")
}

func stageAuthorizedColdManagementRenewal(_, _, _ string, _ acmeissuer.VerifiedRenewal, _ func([32]byte) bool) (bool, error) {
	return false, fail("tls_deploy_linux_only")
}

func pinSealedManagementSource(_ string, _ [32]byte, _ func() bool) func() { return nil }
