package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/cloudstorage"
)

const baiduJournalCommand = "baidu-upload-journal"

func runBaiduJournal(args []string, out io.Writer) error {
	const usage = "expected: happy baidu-upload-journal (--init-new | --fingerprint) ABSOLUTE_PRIVATE_DIRECTORY"
	if len(args) != 2 {
		return errors.New(usage)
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
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, fingerprint)
		return err
	default:
		return errors.New(usage)
	}
}
