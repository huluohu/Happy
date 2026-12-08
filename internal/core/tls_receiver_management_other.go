//go:build !linux

package core

import "context"

type managedTLSReceiver struct{}

func (*Gateway) ConfigureManagedTLSReceiver(string, *ManagementTLS)                  {}
func (*Gateway) ConfigureManagedContainerTLSReceiver(string, *ManagementTLS, string) {}
func (*Gateway) closeManagedTLSReceiverLocked()                                      {}
func (*Gateway) ReadManagedTLSReceiver(Principal) (ManagedTLSReceiverStatus, error) {
	return ManagedTLSReceiverStatus{Phase: "unsupported"}, nil
}
func (*Gateway) ManageTLSReceiver(context.Context, Principal, ManagedTLSReceiverRequest) (ManagedTLSReceiverReply, error) {
	return ManagedTLSReceiverReply{}, fail("invalid_input")
}

func (*Gateway) configureComposeFrontendReceiverLocked(string, *ManagementTLS, *nativeSharedTLS) {}
func (*Gateway) ReadManagedTLSReceiverTarget(Principal, bool) (ManagedTLSReceiverStatus, error) {
	return ManagedTLSReceiverStatus{Phase: "unsupported"}, nil
}
func (*Gateway) ManageTLSReceiverTarget(context.Context, Principal, ManagedTLSReceiverRequest, bool) (ManagedTLSReceiverReply, error) {
	return ManagedTLSReceiverReply{}, fail("invalid_input")
}
