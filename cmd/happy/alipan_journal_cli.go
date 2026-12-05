package main

import (
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/cloudstorage"
)

const alipanJournalCommand = "alipan-upload-journal"

func runAlipanJournal(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "--fingerprint" {
		return errors.New("expected: happy alipan-upload-journal --fingerprint ABSOLUTE_PRIVATE_DIRECTORY")
	}
	fp, e := cloudstorage.AlipanOwnedJournalFingerprint(args[1])
	if e != nil {
		return errors.New("alipan upload journal unavailable")
	}
	_, e = fmt.Fprintln(out, fp)
	return e
}
