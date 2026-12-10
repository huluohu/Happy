package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"

	fb "happy.local/happy/internal/filebrowser"
)

const mountedCatalogCheckCommand = "folders-cold-catalog-check"

// runMountedCatalogCheck is an offline read: it accepts only a bounded
// manifest binding and canonical catalog bytes via stdin. It never opens a
// path, starts a listener, repairs a pending stage or infers owner authority
// from the media being checked.
func runMountedCatalogCheck(args []string, input io.Reader, output io.Writer) error {
	invalid := fmt.Errorf("mounted_media_catalog_refused")
	if len(args) != 0 || input == nil || output == nil {
		return invalid
	}
	var header [4]byte
	if _, err := io.ReadFull(input, header[:]); err != nil {
		return invalid
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > fb.MaxRequestBytes {
		return invalid
	}
	bindingBytes := make([]byte, n)
	if _, err := io.ReadFull(input, bindingBytes); err != nil {
		return invalid
	}
	var binding fb.FolderBinding
	if err := json.Unmarshal(bindingBytes, &binding); err != nil {
		return invalid
	}
	canonical, err := json.Marshal(binding)
	if err != nil || !bytes.Equal(canonical, bindingBytes) {
		return invalid
	}
	raw, err := io.ReadAll(io.LimitReader(input, fb.MaxIndexBytes+1))
	if err != nil || len(raw) > fb.MaxIndexBytes {
		return invalid
	}
	blobs, err := fb.ColdMountedMediaCatalog(raw, binding)
	if err != nil {
		return invalid
	}
	return json.NewEncoder(output).Encode(struct {
		Version int                       `json:"version"`
		Blobs   []fb.ColdMountedMediaBlob `json:"blobs"`
	}{1, blobs})
}
