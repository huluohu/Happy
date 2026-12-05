//go:build !linux

package core

import "os"

func acmeVaultLock(*os.Root, bool) (*os.File, error) {
	return nil, fail("acme_vault_platform_unavailable")
}
