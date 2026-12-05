package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

const smbWorkbenchImportCommand = "smb-workbench-import"

var (
	errSMBWorkbenchImportUsage       = errors.New("smb_workbench_import_usage")
	errSMBWorkbenchImportUnavailable = errors.New("smb_workbench_import_unavailable")
	errSMBWorkbenchImportUnconfirmed = errors.New("smb_workbench_import_durability_unconfirmed")
	errSMBWorkbenchImportReceipt     = errors.New("smb_workbench_import_receipt_unavailable")
)

type smbWorkbenchImportReceipt struct {
	SourceSHA256   string `json:"sourceSHA256"`
	SnapshotSHA256 string `json:"snapshotSHA256"`
	FileSHA256     string `json:"fileSHA256"`
	Bytes          int    `json:"bytes"`
}

func runSMBWorkbenchImport(args []string, out io.Writer) error {
	if len(args) != 6 || out == nil {
		return errSMBWorkbenchImportUsage
	}
	values := make(map[string]string, len(args))
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok || value == "" || values[key] != "" {
			return errSMBWorkbenchImportUsage
		}
		switch key {
		case "--source", "--destination", "--input", "--name", "--expect-sha256", "--input-sha256":
			values[key] = value
		default:
			return errSMBWorkbenchImportUsage
		}
	}
	source, destination, input := values["--source"], values["--destination"], values["--input"]
	for _, p := range []string{source, destination, input} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
			return errSMBWorkbenchImportUsage
		}
	}
	for _, pair := range [][2]string{{source, destination}, {destination, source}, {input, source}, {input, destination}} {
		rel, err := filepath.Rel(pair[1], pair[0])
		if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return errSMBWorkbenchImportUsage
		}
	}
	name := values["--name"]
	if _, _, err := scratchKey("/" + name); err != nil {
		return errSMBWorkbenchImportUsage
	}
	parse := func(raw string) ([sha256.Size]byte, bool) {
		p, err := hex.DecodeString(raw)
		if err != nil || len(p) != sha256.Size || raw != strings.ToLower(raw) {
			return [sha256.Size]byte{}, false
		}
		return [sha256.Size]byte(p), true
	}
	previous, ok := parse(values["--expect-sha256"])
	expected, okInput := parse(values["--input-sha256"])
	if !ok || !okInput {
		return errSMBWorkbenchImportUsage
	}
	receipt, err := importSMBWorkbench(source, destination, input, name, previous, expected)
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		return errSMBWorkbenchImportReceipt
	}
	return nil
}
