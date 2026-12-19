//go:build !linux && !darwin

package cloudstorage

func openBaiduUploadFence(string, string, ...string) (baiduUploadFence, error) {
	return nil, ErrUnsupported
}

func BaiduUploadJournalFingerprint(string) (string, error) { return "", ErrUnsupported }

func InitNewBaiduUploadJournal(string) (BaiduJournalEnrollment, error) {
	return BaiduJournalEnrollment{}, ErrUnsupported
}
