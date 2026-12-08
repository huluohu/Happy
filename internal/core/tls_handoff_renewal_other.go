//go:build !linux

package core

import (
	"context"
	"time"

	"happy.local/happy/internal/acmeissuer"
)

type enrolledRenewalHandoff struct {
	path, label, target, previous string
	digest                        [32]byte
	rolling, catchUp              bool
}

func pinRenewalHandoff(string, string, string, bool, func(string) bool) (*enrolledRenewalHandoff, error) {
	return nil, fail("frontend_acme_handoff_invalid")
}
func (*enrolledRenewalHandoff) run(context.Context, *ManagementTLS, string, time.Time, *acmeissuer.VerifiedRenewal, func() bool, func() bool) string {
	return "unconfirmed"
}

func (*enrolledRenewalHandoff) current() bool { return false }
