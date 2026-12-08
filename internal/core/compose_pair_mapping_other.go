//go:build !linux

package core

func (*Gateway) loadComposePairMappingLocked(*nativeSharedTLS) {}
func (*Gateway) ManageComposePairMapping(Principal, ComposeMappingCommand) (ComposeMappingReply, error) {
	return ComposeMappingReply{}, fail("invalid_input")
}
