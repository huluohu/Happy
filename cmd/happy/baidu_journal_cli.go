package main

import (
	"errors"
	"fmt"
	"io"

	"happy.local/happy/internal/cloudstorage"
)

const baiduJournalCommand = "baidu-upload-journal"

func runBaiduJournal(args []string, out io.Writer) error {
	if len(args) != 2 || args[0] != "--fingerprint" {
		return errors.New("expected: happy baidu-upload-journal --fingerprint ABSOLUTE_PRIVATE_DIRECTORY")
	}
	fingerprint, e := cloudstorage.BaiduUploadJournalFingerprint(args[1])
	if e != nil {
		return e
	}
	_, e = fmt.Fprintln(out, fingerprint)
	return e
}
