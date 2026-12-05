package native

import (
	"errors"
	"path"
	"strconv"
	"strings"
)

var errCgroupRootAbsent = errors.New("verified_cgroup_root_absent")

type cgroupHierarchy struct {
	Filesystem                                       uint64
	MountID                                          uint64
	MountRoot, MountPoint, MountType, PID1Membership string
	HasLegacyMount, RootTrusted, SameCgroupNamespace bool
}

func validateUnifiedCgroup(o cgroupHierarchy) error {
	membership := strings.TrimSuffix(o.PID1Membership, "\n")
	if o.Filesystem != 0x63677270 || o.MountID == 0 || o.MountRoot != "/" || o.MountPoint != "/sys/fs/cgroup" || o.MountType != "cgroup2" || o.HasLegacyMount || !o.RootTrusted || !o.SameCgroupNamespace || !strings.HasPrefix(membership, "0::/") || strings.ContainsAny(membership, "\n\r\x00") || path.Clean(strings.TrimPrefix(membership, "0::")) != strings.TrimPrefix(membership, "0::") {
		return errors.New("trusted_unified_cgroup_v2_required")
	}
	return nil
}

// Absence has meaning only after the descriptor-bound hierarchy is verified.
// Tests inject observations here; production has no configurable host backend.
func observeStoppedCgroup(group string, hierarchy func() (cgroupHierarchy, error), subtree func(string) (bool, error)) (bool, error) {
	target, e := cgroupObservationTarget(group)
	if e != nil {
		return false, e
	}
	o, e := hierarchy()
	if e != nil {
		return false, e
	}
	if e = validateUnifiedCgroup(o); e != nil {
		return false, e
	}
	empty, e := subtree(target)
	if errors.Is(e, errCgroupRootAbsent) {
		return true, nil
	}
	if e != nil {
		return false, e
	}
	return empty, nil
}
func cgroupMountInfo(raw []byte, mountID uint64) (cgroupHierarchy, error) {
	var out cgroupHierarchy
	found := false
	seen := map[uint64]bool{}
	if len(raw) == 0 || len(raw) > 1<<20 || mountID == 0 {
		return out, errors.New("cgroup_mountinfo_invalid")
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		halves := strings.Split(line, " - ")
		if len(halves) != 2 {
			return out, errors.New("cgroup_mountinfo_invalid")
		}
		before, after := strings.Fields(halves[0]), strings.Fields(halves[1])
		if len(before) < 6 || len(after) < 3 {
			return out, errors.New("cgroup_mountinfo_invalid")
		}
		id, e := strconv.ParseUint(before[0], 10, 64)
		if e != nil || id == 0 || seen[id] {
			return out, errors.New("cgroup_mountinfo_ambiguous")
		}
		seen[id] = true
		if after[0] == "cgroup" {
			out.HasLegacyMount = true
		}
		if id == mountID {
			found = true
			out.MountID = id
			out.MountRoot = before[3]
			out.MountPoint = before[4]
			out.MountType = after[0]
		}
	}
	if !found {
		return out, errors.New("cgroup_descriptor_mount_unbound")
	}
	return out, nil
}
