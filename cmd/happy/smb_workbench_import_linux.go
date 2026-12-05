//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"happy.local/happy/internal/core"
)

// Import one confirmed input into a new snapshot. Never mutate the source,
// reuse a non-empty destination, or acquire credentials for an SMB listener.
func importSMBWorkbench(source, destination, input, name string, previous, expected [sha256.Size]byte) (smbWorkbenchImportReceipt, error) {
	var none smbWorkbenchImportReceipt
	from, err := openSMBWorkbenchMode(source, &previous, smbWorkbenchReadExclusive)
	if err != nil {
		return none, err
	}
	defer from.Close()
	key, _, err := scratchKey("/" + name)
	if err != nil || from.disk.(*smbWorkspaceDisk).state == nil ||
		from.rows[key] != nil || len(from.rows) >= smbScratchEntries {
		return none, errSMBWorkbenchImportUnavailable
	}
	to, err := openSMBWorkbench(destination)
	if err != nil {
		return none, err
	}
	defer to.Close()
	next := to.disk.(*smbWorkspaceDisk)
	if next.state != nil {
		return none, errSMBWorkbenchImportUnavailable
	}
	contents, err := core.ReadSMBWorkbenchImportFile(input, min(smbScratchFileLimit, smbScratchTotalLimit-from.size))
	defer clear(contents)
	if err != nil || sha256.Sum256(contents) != expected {
		return none, errSMBWorkbenchImportUnavailable
	}
	entries := make(map[string][]byte, len(from.rows)+1)
	for _, row := range from.rows {
		entries[row.name] = row.data
	}
	entries[name] = contents
	raw, err := json.Marshal(entries)
	defer clear(raw)
	if err != nil {
		return none, errSMBWorkbenchImportUnavailable
	}
	checksum := sha256.Sum256(raw)
	if err := next.Save(entries); err != nil {
		if next.poisoned {
			return none, errSMBWorkbenchImportUnconfirmed
		}
		return none, errSMBWorkbenchImportUnavailable
	}
	return smbWorkbenchImportReceipt{hex.EncodeToString(previous[:]), hex.EncodeToString(checksum[:]),
		hex.EncodeToString(expected[:]), len(contents)}, nil
}
