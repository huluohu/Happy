package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

const dockerMountedImportReceiveCommand = "docker-mounted-import-receive"

var errDockerMountedImportReceive = errors.New("docker_mounted_import_receive_refused")
var restoreWireIdentity = regexp.MustCompile("^[0-9]+:[1-9][0-9]*$")
var restoreWireHex = regexp.MustCompile("^[0-9a-f]{64}$")
var restoreWireBlob = regexp.MustCompile("^b-[0-9a-f]{32}$")

var restoreAppLimits = map[string]int64{
	"state.json": 8 << 20, "state.json.identity-required": 128, "file-folders-enrolled-v1.json": 4096,
	"management-tls.json": 98304, "management-ca.pem": 1 << 20, "password-policy.json": 4 << 20,
}

type restoreImportLeaf struct {
	name, sha string
	size      int64
}

// The wire frame is a bounded ordered list of [leaf,size,sha256] arrays;
// there are no path, permission, owner or duplicate-object-key semantics.
func readRestoreImportLeaves(input io.Reader, role string) ([]restoreImportLeaf, error) {
	if input == nil || (role != "application" && role != "storage") {
		return nil, errDockerMountedImportReceive
	}
	var frame [4]byte
	if _, err := io.ReadFull(input, frame[:]); err != nil {
		return nil, errDockerMountedImportReceive
	}
	size := binary.BigEndian.Uint32(frame[:])
	if size == 0 || size > 16384 {
		return nil, errDockerMountedImportReceive
	}
	header := make([]byte, size)
	if _, err := io.ReadFull(input, header); err != nil {
		return nil, errDockerMountedImportReceive
	}
	var rows [][]json.RawMessage
	if json.Unmarshal(header, &rows) != nil || len(rows) == 0 || len(rows) > 65 {
		return nil, errDockerMountedImportReceive
	}
	seen := make(map[string]bool)
	out := make([]restoreImportLeaf, 0, len(rows))
	var blobBytes int64
	for _, raw := range rows {
		var row restoreImportLeaf
		if len(raw) != 3 || json.Unmarshal(raw[0], &row.name) != nil || json.Unmarshal(raw[1], &row.size) != nil ||
			json.Unmarshal(raw[2], &row.sha) != nil || string(raw[1]) != fmt.Sprint(row.size) ||
			row.size < 0 || !restoreWireHex.MatchString(row.sha) || seen[row.name] {
			return nil, errDockerMountedImportReceive
		}
		seen[row.name] = true
		if role == "application" {
			max, allowed := restoreAppLimits[row.name]
			if !allowed || row.size == 0 || row.size > max {
				return nil, errDockerMountedImportReceive
			}
		} else if row.name == "index.json" {
			if row.size == 0 || row.size > 2<<20 {
				return nil, errDockerMountedImportReceive
			}
		} else {
			if !restoreWireBlob.MatchString(row.name) || row.size > 32<<20 || row.size > (124<<20)-blobBytes {
				return nil, errDockerMountedImportReceive
			}
			blobBytes += row.size
		}
		out = append(out, row)
	}
	if role == "application" && len(seen) != len(restoreAppLimits) || role == "storage" && !seen["index.json"] {
		return nil, errDockerMountedImportReceive
	}
	return out, nil
}

func runDockerMountedImportReceive(args []string, input io.Reader) error {
	if len(args) != 4 || args[0] != "--role" || args[2] != "--root-identity" || !restoreWireIdentity.MatchString(args[3]) {
		return errDockerMountedImportReceive
	}
	root := "/var/lib/happy"
	if args[1] == "storage" {
		root = "/var/lib/happy-storage"
	} else if args[1] != "application" {
		return errDockerMountedImportReceive
	}
	return receiveDockerMountedImport(root, args[1], args[3], input)
}
