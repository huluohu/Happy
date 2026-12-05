//go:build !linux && !darwin

package cloudstorage

func openReference115Journal(dir, identity, profile, fingerprint string) (reference115AttemptJournal, error) {
	return nil, Err115AttemptReserved
}

func Reference115JournalFingerprint(string) (string, error) { return "", Err115AttemptReserved }
