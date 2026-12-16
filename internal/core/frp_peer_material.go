package core

import "path/filepath"

// ReadFRPPeerMaterial takes a bounded, same-root snapshot for one native FRP
// role. Original owner-private files are never changed. Callers own and must
// clear all returned byte slices; partial failures are cleared here.
func ReadFRPPeerMaterial(dir string, includeVisitorSecret bool) (files map[string][]byte, err error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, fail("frp_peer_credentials_unavailable")
	}
	root, err := openLocalPrivateInputRoot(dir)
	if err != nil {
		return nil, fail("frp_peer_credentials_unavailable")
	}
	defer root.Close()
	files = make(map[string][]byte, 4)
	entries := frpPeerMaterialEntries(includeVisitorSecret)
	for _, entry := range entries {
		raw, e := localRead(root, entry.name, entry.limit)
		if e != nil || len(raw) == 0 {
			clear(raw)
			for _, data := range files {
				clear(data)
			}
			return nil, fail("frp_peer_credentials_unavailable")
		}
		files[entry.name] = raw
	}
	return files, nil
}

type frpPeerMaterialEntry struct {
	name  string
	limit int
}

func frpPeerMaterialEntries(includeVisitorSecret bool) []frpPeerMaterialEntry {
	entries := []frpPeerMaterialEntry{
		{"ca.pem", 16 << 10}, {"role-cert.pem", 16 << 10}, {"role-key.pem", 16 << 10}, {"token", 65},
	}
	if includeVisitorSecret {
		entries = append(entries, frpPeerMaterialEntry{"visitor-secret", 65})
	}
	return entries
}
