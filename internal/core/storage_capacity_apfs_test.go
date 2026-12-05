package core

import (
	"math"
	"testing"
)

func TestStorageCapacityAPFSAccounting(t *testing.T) {
	apfs := [16]byte{'a', 'p', 'f', 's'}
	for _, tc := range []struct {
		name      string
		fsType    [16]byte
		local     bool
		readOnly  bool
		blocks    uint64
		free      uint64
		available uint64
		blockSize uint32
		wanted    storageCapacitySample
		err       error
	}{
		{"local apfs", apfs, true, false, 10, 6, 4, 4096, storageCapacitySample{40960, 24576, 16384, false}, nil},
		{"readonly", apfs, true, true, 10, 6, 4, 4096, storageCapacitySample{40960, 24576, 16384, true}, nil},
		{"no local flag", apfs, false, false, 10, 6, 4, 4096, storageCapacitySample{}, capacityFilesystemUnsupported},
		{"other type", [16]byte{'s', 'm', 'b', 'f', 's'}, true, false, 10, 6, 4, 4096, storageCapacitySample{}, capacityFilesystemUnsupported},
		{"apfs prefix only", [16]byte{'a', 'p', 'f', 's', '-'}, true, false, 10, 6, 4, 4096, storageCapacitySample{}, capacityFilesystemUnsupported},
		{"zero unit", apfs, true, false, 10, 6, 4, 0, storageCapacitySample{}, capacityInvalidObservation},
		{"available above free", apfs, true, false, 10, 4, 6, 4096, storageCapacitySample{}, capacityInvalidObservation},
		{"overflow", apfs, true, false, math.MaxUint64, 6, 4, 4096, storageCapacitySample{}, capacityInvalidObservation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := storageCapacityAPFS(tc.fsType, tc.local, tc.readOnly, tc.blocks, tc.free, tc.available, tc.blockSize)
			if got != tc.wanted || err != tc.err {
				t.Fatalf("measurement=%+v reason=%v", got, err)
			}
		})
	}
}
