package cloudstorage

// BaiduJournalEnrollment is the non-secret native profile fragment for a new
// journal. It contains neither an OAuth application key nor an account grant.
type BaiduJournalEnrollment struct {
	Directory   string `json:"uploadJournalDirectory"`
	Identity    string `json:"uploadJournalIdentity"`
	Fingerprint string `json:"uploadJournalFingerprint"`
}
