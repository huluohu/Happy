//go:build !linux && !darwin

package cloudstorage

func openQuarkOwnedJournal(dir, identity, profile string) (quarkUploadJournal, error) {
	return nil, ErrUnsupported
}
