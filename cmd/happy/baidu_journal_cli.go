package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/cloudstorage"
)

const baiduJournalCommand = "baidu-upload-journal"
const baiduJournalUsage = "Usage: happy baidu-upload-journal (--init-new | --fingerprint) ABSOLUTE_PRIVATE_DIRECTORY"

var errBaiduJournalUsage = errors.New(baiduJournalUsage)

func runBaiduJournal(args []string, out io.Writer) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		_, err := fmt.Fprintln(out, baiduJournalUsage+`

  --init-new      Initialize an existing empty private directory once; print the profile JSON fields.
  --fingerprint   Read the fingerprint of the original existing journal without changing it.
Do not remove an existing marker or initialize a copy of an old journal.`)
		return err
	}
	if len(args) != 2 {
		return errBaiduJournalUsage
	}
	switch args[0] {
	case "--init-new":
		enrollment, err := cloudstorage.InitNewBaiduUploadJournal(args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(enrollment)
	case "--fingerprint":
		fingerprint, err := cloudstorage.BaiduUploadJournalFingerprint(args[1])
		if errors.Is(err, cloudstorage.ErrBaiduUploadReserved) {
			return errors.New("cannot read the fingerprint of the original private Baidu upload journal; leave its marker unchanged")
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, fingerprint)
		return err
	default:
		return errBaiduJournalUsage
	}
}
