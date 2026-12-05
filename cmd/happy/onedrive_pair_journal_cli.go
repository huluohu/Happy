package main

import (
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/onedrive"
)

const oneDrivePairJournalCommand = "onedrive-pair-journal"

var errOneDrivePairJournalUsage = errors.New("expected: happy onedrive-pair-journal --initialize ABSOLUTE_PRIVATE_DIRECTORY")

func runOneDrivePairJournal(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "--initialize" {
		return errOneDrivePairJournalUsage
	}
	fingerprint, e := onedrive.ScheduledPairJournalFingerprint(args[1], true)
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(out, fingerprint)
	return e
}
