package cloudstorage

// BaiduSetup describes the private runtime's existing admission state. It is
// not a configuration editor, provider probe, grant, or upload authorization.
type BaiduSetup struct {
	Mode             string `json:"mode"`
	WriteCustody     string `json:"writeCustody"`
	Consent          string `json:"consent"`
	Directory        bool   `json:"directory"`
	SettingsEditable bool   `json:"settingsEditable"`
}

// BaiduSetupStatus only observes local custody and the requesting session's
// in-memory consent. It never opens a callback or contacts Baidu.
func (c *BrowserConnection) BaiduSetupStatus(owner string) BaiduSetup {
	s := BaiduSetup{Mode: "not-configured", WriteCustody: "not-applicable", Consent: "not-applicable"}
	if c.provider != "baidu" {
		return s
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s.Mode, s.Consent, s.Directory = "managed-read-only", "required", c.openDirectory != nil
	if c.baiduUpload != nil {
		s.Mode = "managed-sync"
		if c.baiduUpload.manualOnly || c.baiduTimedPaused.Load() {
			s.Mode = "managed-manual-upload"
		}
		s.WriteCustody = "blocked"
		if c.baiduModeChangeUnconfirmed {
			s.Mode = "mode-change-unconfirmed"
		}
		if c.baiduUploadReady() {
			s.WriteCustody = "ready"
			s.SettingsEditable = !c.baiduModeChangeUnconfirmed && c.baiduModeBinding != "" && c.baiduModeCustody()
		}
	}
	if l := c.lease; l.owned(owner) && l.ctx.Err() == nil && c.clock().Before(l.expires) {
		switch {
		case l.reader != nil:
			s.Consent = "connected"
		case l.directoryPending != nil && (l.directoryPending.declined.Load() || l.directoryPending.ctx.Err() != nil):
			// Expired pending consent is not a usable review.
		case l.directoryPending != nil && !l.directoryBusy && len(l.directoryPending.codes) == 1:
			s.Consent = "review-required"
		default:
			s.Consent = "pending"
		}
	}
	return s
}
