//go:build !linux

package cloudstorage

func openGoogleContainerJournal(string, string, string, string) (googleCreateJournal, error) {
	return nil, ErrUnsupported
}
