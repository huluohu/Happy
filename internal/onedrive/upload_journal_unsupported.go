//go:build !linux && !darwin

package onedrive

import (
	"context"
	"errors"
)

var ErrUploadJournal = errors.New("onedrive upload journal is unavailable")

type UploadJournal struct{}

func OpenUploadJournal(string, string) (*UploadJournal, error) { return nil, ErrUploadJournal }
func (*UploadJournal) Close() error                            { return ErrUploadJournal }
func (*CreateOnlyUploader) CreateDurable(context.Context, *UploadJournal, string, string, []byte) (CreatedFile, error) {
	return CreatedFile{}, ErrUploadJournal
}

func (*UploadJournal) pairPrior(string, string, string, string, int) (CreatedFile, bool, error) {
	return CreatedFile{}, true, ErrUploadJournal
}

func ScheduledPairJournalFingerprint(string, bool) (string, error) { return "", ErrUploadJournal }
func (*UploadJournal) checkAnchor() bool                           { return false }
func (*UploadJournal) requireAnchor(string) error                  { return ErrUploadJournal }
