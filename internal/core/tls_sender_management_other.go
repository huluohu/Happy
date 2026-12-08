//go:build !linux

package core

import "context"

type managedTLSSender struct{}

func (*Gateway) ConfigureManagedTLSSender(string)       {}
func (*Gateway) configureManagedTLSSenderLocked(string) {}
func (*Gateway) closeManagedTLSSenderLocked()           {}
func (*Gateway) ReadManagedTLSSender(Principal) (ManagedTLSSenderStatus, error) {
	return ManagedTLSSenderStatus{Phase: "unsupported"}, nil
}
func (*Gateway) ManageTLSSender(context.Context, Principal, ManagedTLSSenderRequest) (ManagedTLSSenderReply, error) {
	return ManagedTLSSenderReply{}, fail("invalid_input")
}
