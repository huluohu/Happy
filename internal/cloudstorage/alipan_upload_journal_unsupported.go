//go:build !linux && !darwin

package cloudstorage

func openAlipanOwnedJournal(dir, identity, profile string, expected ...string) (alipanOwnedJournal, error) {
	return nil, ErrUnsupported
}

func AlipanOwnedJournalFingerprint(string) (string, error) { return "", ErrUnsupported }
