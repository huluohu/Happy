//go:build !linux

package core

import (
	"context"

	"happy.local/happy/internal/acmeissuer"
)

type enrolledRenewalHandoff struct {
	path, label, target, previous string
	digest                        [32]byte
}

func pinRenewalHandoff(string, string, string, func(string) bool) (*enrolledRenewalHandoff, error) {
	return nil, fail("frontend_acme_handoff_invalid")
}
func (*enrolledRenewalHandoff) run(context.Context, *ManagementTLS, *acmeissuer.VerifiedRenewal, func() bool) string {
	return "unconfirmed"
}

func (*enrolledRenewalHandoff) current() bool { return false }
