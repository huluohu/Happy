package cloudstorage

import "crypto/subtle"

// ConfigureBaiduRelayedMode is a startup-only option for the previously
// admitted relay + journal + data contract. Read-only/native/manual-only
// constructors cannot opt in.
func (c *BrowserConnection) ConfigureBaiduRelayedMode(initial, binding string, current func() bool) bool {
	if c.provider != "baidu" || !c.baiduUploadReady() || c.baiduUpload.manualOnly ||
		c.baiduUpload.currentData == nil || len(binding) != 64 || current == nil || !current() || (initial != "timed" && initial != "manual") {
		return false
	}
	c.baiduModeBinding = binding
	c.baiduModeCustody = current
	c.baiduTimedPaused.Store(initial == "manual")
	return true
}

// ChangeBaiduRelayedMode binds the exact previously displayed owner lease and
// mode. The callback is local persistence only; no provider work runs while
// this lock is held. An indeterminate response is handled by status re-read,
// never by replaying the retired consent.
func (c *BrowserConnection) ChangeBaiduRelayedMode(owner, grant, expected, next string,
	persist func(binding string, retire func()) bool) (retired, applied bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.lease
	mode := "timed"
	if c.baiduTimedPaused.Load() {
		mode = "manual"
	}
	if c.baiduModeChangeUnconfirmed || c.baiduModeBinding == "" || !c.baiduModeCustody() || !c.baiduUploadReady() || expected != mode || next == expected ||
		(next != "timed" && next != "manual") || owner == "" || len(grant) != 64 || !l.owned(owner) ||
		l.reader == nil || l.directoryPending != nil || l.directoryBusy || l.ctx.Err() != nil ||
		!c.clock().Before(l.expires) || subtle.ConstantTimeCompare([]byte(l.baiduDisconnectRevision), []byte(grant)) != 1 ||
		persist == nil {
		return false, false
	}
	retired = false
	applied = persist(c.baiduModeBinding, func() {
		retired = true
		// Cancel the old lease before publishing the new mode; even an
		// uncertain write must never leave the old execution grant alive.
		c.baiduTimedPaused.Store(true)
		c.clear()
	})
	if retired {
		if applied {
			c.baiduTimedPaused.Store(next == "manual")
		} else {
			// A same-process read cannot prove the save was durable. Keep the
			// execution gate closed and do not treat the pause as a preference.
			c.baiduModeChangeUnconfirmed = true
		}
	}
	return retired, applied
}
