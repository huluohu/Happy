package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
)

const smbWorkbenchCopyCommand = "smb-workbench-copy"

var (
	errSMBWorkbenchCopyUsage       = errors.New("smb_workbench_copy_usage")
	errSMBWorkbenchCopyReceipt     = errors.New("smb_workbench_copy_receipt_unavailable")
	errSMBWorkbenchCopyUnconfirmed = errors.New("smb_workbench_copy_durability_unconfirmed")
)

type smbWorkbenchCopyReceipt struct {
	Files                int    `json:"files"`
	Bytes                int    `json:"bytes"`
	SHA256               string `json:"sha256"`
	PendingLeftUntouched bool   `json:"pendingLeftUntouched,omitempty"`
}

func copySMBWorkbench(source, destination string) (smbWorkbenchCopyReceipt, error) {
	return copySMBWorkbenchChecked(source, destination, nil)
}

func runSMBWorkbenchCopy(args []string, out io.Writer) error {
	if out == nil {
		return errSMBWorkbenchCopyUsage
	}
	fs := flag.NewFlagSet(smbWorkbenchCopyCommand, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	source := fs.String("source", "", "")
	destination := fs.String("destination", "", "")
	salvage := fs.Bool("salvage-confirmed", false, "")
	expected := fs.String("expect-sha256", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *source == "" || *destination == "" || *source == *destination {
		return errSMBWorkbenchCopyUsage
	}
	var pin *[sha256.Size]byte
	if fs.NFlag() == 4 && len(args) == 4 && *salvage {
		raw, err := hex.DecodeString(*expected)
		if err != nil || len(raw) != sha256.Size || strings.ToLower(*expected) != *expected {
			return errSMBWorkbenchCopyUsage
		}
		copy := [sha256.Size]byte(raw)
		pin = &copy
	} else if fs.NFlag() != 2 || len(args) != 2 || *salvage || *expected != "" {
		return errSMBWorkbenchCopyUsage
	}
	receipt, err := copySMBWorkbenchChecked(*source, *destination, pin)
	if err != nil {
		return err
	}
	if json.NewEncoder(out).Encode(receipt) != nil {
		return errSMBWorkbenchCopyReceipt
	}
	return nil
}
