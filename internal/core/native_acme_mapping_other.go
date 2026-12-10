//go:build !linux

package core

import "context"

func publishNativeACMEPair(context.Context, string, string, string, string, *ManagementTLS, func() bool) error {
	return fail("frontend_acme_mapping_unavailable")
}

func ResolveNativeACMEMappedPair(directory, expectedHost string) (NativeACMEMappedPair, error) {
	return NativeACMEMappedPair{}, fail("frontend_acme_mapping_unavailable")
}
