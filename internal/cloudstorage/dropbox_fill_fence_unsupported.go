//go:build !linux && !darwin

package cloudstorage

func openDropboxBrowserFence(string) (dropboxAttemptFence, error) { return nil, ErrUnsupported }
