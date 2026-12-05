//go:build !linux && !darwin

package cloudstorage

func openGoogleCreateJournal(string) (googleCreateJournal, error) { return nil, ErrUnsupported }
