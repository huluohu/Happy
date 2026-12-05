//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
)

func exportSMBWorkbench(source, file, output string, expected [sha256.Size]byte) (smbWorkbenchExportReceipt, error) {
	var empty smbWorkbenchExportReceipt
	directory, name := filepath.Dir(output), filepath.Base(output)
	if strings.EqualFold(name, smbWorkspaceState) {
		return empty, errSMBWorkbenchExportUnavailable
	}
	review, err := readSMBWorkbenchReview(source, &expected, smbWorkbenchReadExclusive)
	if err != nil {
		return empty, err
	}
	defer review.Close()
	contents, err := review.ReadFile("/" + file)
	if err != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	defer clear(contents)
	root, err := core.OpenSMBPrivateWorkbench(directory)
	if err != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	for _, entry := range []string{name, smbWorkspaceState, smbWorkspaceTemp} {
		if _, err := root.Lstat(entry); !errors.Is(err, os.ErrNotExist) {
			return empty, errSMBWorkbenchExportUnavailable
		}
	}
	staging := ".happy-smb-export-" + rand.Text()
	outputFile, err := root.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	pending := true
	defer func() {
		if pending {
			_ = root.Remove(staging)
		}
	}()
	n, writeErr := outputFile.Write(contents)
	fi, statErr := outputFile.Stat()
	syncErr := outputFile.Sync()
	closeErr := outputFile.Close()
	if writeErr != nil || n != len(contents) || statErr != nil || fi.Mode() != 0600 || fi.Size() != int64(n) ||
		syncErr != nil || closeErr != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	fd := int(dir.Fd())
	if unix.Renameat2(fd, staging, fd, name, unix.RENAME_NOREPLACE) != nil {
		return empty, errSMBWorkbenchExportUnavailable
	}
	pending = false
	if dir.Sync() != nil {
		return empty, errSMBWorkbenchExportUnconfirmed
	}
	digest := sha256.Sum256(contents)
	return smbWorkbenchExportReceipt{hex.EncodeToString(expected[:]), hex.EncodeToString(digest[:]), n}, nil
}
