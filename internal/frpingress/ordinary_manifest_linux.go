//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"crypto/sha256"
	"encoding/binary"
)

type approvedRoute struct {
	Name     string
	ID, Leaf [32]byte
}

// ordinaryHelperManifest is already approved and measured by the launcher.
// Neither a runtime-reported name nor a wire field creates a service binding.
type ordinaryHelperManifest struct {
	routes   []ordinaryAuthorityRoute
	frpNames []string
}

func (m ordinaryHelperManifest) vendorRoster() ([]approvedRoute, error) {
	if _, err := ordinaryAuthorityRoutesSeal(m.routes); err != nil || len(m.frpNames) != len(m.routes) {
		return nil, ErrRetirementUnavailable
	}
	names := make(map[string]bool, len(m.routes))
	leaves := make(map[[32]byte]bool, len(m.routes))
	roster := make([]approvedRoute, 0, len(m.routes))
	for i, row := range m.routes {
		name := m.frpNames[i]
		if name == "" || len(name) > 128 || names[name] || leaves[row.principal] {
			return nil, ErrRetirementUnavailable
		}
		names[name], leaves[row.principal] = true, true
		roster = append(roster, approvedRoute{Name: name, ID: row.route, Leaf: row.principal})
	}
	return roster, nil
}

// seal commits the requested FRP names, opaque routes, service IDs and
// leaf pins in the same order. The reviewed profile must pin this manifest.
func (m ordinaryHelperManifest) seal() ([32]byte, error) {
	if _, err := m.vendorRoster(); err != nil {
		return [32]byte{}, err
	}
	routes, err := ordinaryAuthorityRoutesSeal(m.routes)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("happy:frp:ordinary-helper-manifest:v1\x00"))
	h.Write(routes[:])
	for _, name := range m.frpNames {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(name)))
		h.Write(size[:])
		h.Write([]byte(name))
	}
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result, nil
}
