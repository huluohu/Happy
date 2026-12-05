package core

// Accept only Darwin's NUL-terminated local APFS report. This classifies
// capacity observations, not storage custody, quota, or write availability.
func storageCapacityAPFS(fsType [16]byte, local, readOnly bool, blocks, free, available uint64, unit uint32) (storageCapacitySample, error) {
	if !local || [5]byte(fsType[:5]) != [5]byte{'a', 'p', 'f', 's', 0} {
		return storageCapacitySample{}, capacityFilesystemUnsupported
	}
	return storageCapacityFromBlocks(blocks, free, available, uint64(unit), readOnly)
}
