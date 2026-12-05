//go:build !linux && (!darwin || ios)

package core

func openStorageCapacitySource(_ string) storageCapacitySource {
	return failedStorageCapacitySource{capacityPlatformUnsupported}
}
