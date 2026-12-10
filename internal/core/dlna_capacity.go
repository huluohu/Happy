package core

// Leave the maximum size of two state images for management writes and recovery.
// The copy estimate includes an allowance for per-file allocation/metadata;
// the second measurement checks actual charged space. These checks coordinate
// DLNA copies, not unrelated processes, other features writing concurrently,
// filesystem quotas, or a guarantee that subsequent state writes succeed.
const dlnaStateReserve = 2 * stateMaxBytes
const dlnaSpoolAllowance = 1 << 20

type dlnaSpoolCapacitySource interface {
	readDLNASpoolCapacity() (storageCapacitySample, error)
}

func (g *Gateway) checkDLNASpoolHeadroom(copyBytes uint64) error {
	source := g.storageCapacity
	if source == nil {
		return fail("dlna_state_space_unavailable")
	}
	read := source.Read
	if native, ok := source.(dlnaSpoolCapacitySource); ok {
		read = native.readDLNASpoolCapacity
	}
	sample, err := read()
	if err != nil || sample.ReadOnly || sample.Total == 0 || sample.Free > sample.Total || sample.Available > sample.Free {
		return fail("dlna_state_space_unavailable")
	}
	if sample.Available < dlnaStateReserve || sample.Available-dlnaStateReserve < copyBytes {
		return fail("dlna_state_space_low")
	}
	return nil
}
