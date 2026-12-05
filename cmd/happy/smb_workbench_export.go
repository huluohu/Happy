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

const smbWorkbenchExportCommand = "smb-workbench-export"

var (
	errSMBWorkbenchExportUsage       = errors.New("smb_workbench_export_usage")
	errSMBWorkbenchExportUnavailable = errors.New("smb_workbench_export_unavailable")
	errSMBWorkbenchExportUnconfirmed = errors.New("smb_workbench_export_durability_unconfirmed")
	errSMBWorkbenchExportReceipt     = errors.New("smb_workbench_export_receipt_unavailable")
)

type smbWorkbenchExportReceipt struct {
	SnapshotSHA256 string `json:"snapshotSHA256"`
	FileSHA256     string `json:"fileSHA256"`
	Bytes          int    `json:"bytes"`
}

func runSMBWorkbenchExport(args []string, out io.Writer) error {
	if len(args) != 4 || out == nil {
		return errSMBWorkbenchExportUsage
	}
	values := make(map[string]string, len(args))
	for _, arg := range args {
		key, val, ok := strings.Cut(arg, "=")
		if !ok || val == "" || values[key] != "" {
			return errSMBWorkbenchExportUsage
		}
		switch key {
		case "--source", "--file", "--output", "--expect-sha256":
			values[key] = val
		default:
			return errSMBWorkbenchExportUsage
		}
	}
	source, file, output := values["--source"], values["--file"], values["--output"]
	if _, _, err := scratchKey("/" + file); err != nil {
		return errSMBWorkbenchExportUsage
	}
	if !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return errSMBWorkbenchExportUsage
	}
	if _, _, err := scratchKey("/" + filepath.Base(output)); err != nil {
		return errSMBWorkbenchExportUsage
	}
	raw := values["--expect-sha256"]
	digest, err := hex.DecodeString(raw)
	if err != nil || len(digest) != sha256.Size || strings.ToLower(raw) != raw {
		return errSMBWorkbenchExportUsage
	}
	receipt, err := exportSMBWorkbench(source, file, output, [sha256.Size]byte(digest))
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		return errSMBWorkbenchExportReceipt
	}
	return nil
}
