//go:build !linux

package main

import (
	"crypto/sha256"
	"errors"
)

func openSMBWorkbench(string) (*smbScratch, error) {
	return nil, errors.New("smb_workbench_requires_linux")
}

func copySMBWorkbenchChecked(string, string, *[sha256.Size]byte) (smbWorkbenchCopyReceipt, error) {
	return smbWorkbenchCopyReceipt{}, errors.New("smb_workbench_requires_linux")
}

func openSMBWorkbenchReview(string, *[sha256.Size]byte) (*smbWorkbenchReview, error) {
	return nil, errors.New("smb_workbench_requires_linux")
}

func exportSMBWorkbench(string, string, string, [sha256.Size]byte) (smbWorkbenchExportReceipt, error) {
	return smbWorkbenchExportReceipt{}, errors.New("smb_workbench_requires_linux")
}

func importSMBWorkbench(string, string, string, string, [sha256.Size]byte, [sha256.Size]byte) (smbWorkbenchImportReceipt, error) {
	return smbWorkbenchImportReceipt{}, errors.New("smb_workbench_requires_linux")
}
