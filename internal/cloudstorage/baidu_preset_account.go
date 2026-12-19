package cloudstorage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// ErrBaiduPairAccountChanged marks a verified live account mismatch, not unavailable identity.
var ErrBaiduPairAccountChanged = errors.New("baidu_pair_account_changed")

// WithWriteAccount is called before publishing a write schedule. The copy
// keeps the account immutable and scoped to this particular job and lease.
func (s *BaiduScheduledSource) WithWriteAccount(ctx context.Context) (*BaiduScheduledSource, error) {
	if s.c.baiduUpload == nil {
		return nil, ErrScope
	}
	if s.c.baiduUpload.currentData == nil {
		return s, nil
	}
	key, err := s.PresetAccount(ctx)
	if err != nil {
		return nil, err
	}
	return s.WithVerifiedPairAccount(key)
}

// WithVerifiedPairAccount attaches a provider-derived account binding after
// the owner-selected saved pair has been verified locally. It must not be
// called with request-supplied account data. A running lease cannot be
// rebound to a different account by this method.
func (s *BaiduScheduledSource) WithVerifiedPairAccount(binding string) (*BaiduScheduledSource, error) {
	if len(binding) != sha256.Size*2 {
		return nil, ErrScope
	}
	raw, err := hex.DecodeString(binding)
	if err != nil || hex.EncodeToString(raw) != binding || !s.Active() ||
		!s.c.baiduBatchWritable() || (s.writeAccount != "" && s.writeAccount != binding) {
		return nil, ErrScope
	}
	pinned := *s
	pinned.writeAccount = binding
	return &pinned, nil
}

// AdmitWriteAccount is called only at publication, after validating the
// reviewed grant, local folder and any saved pair. The first admitted write
// job fixes the provider-derived comparison hash for this lease. A later
// Start, even in the other direction, may not silently adopt a new account.
// No request-supplied binding or provider lookup is accepted here.
func (s *BaiduScheduledSource) AdmitWriteAccount() bool {
	if s == nil || s.lease == nil || s.lease.ctx == nil || len(s.writeAccount) != 2*sha256.Size || s.lease.ctx.Err() != nil {
		return false
	}
	account := s.writeAccount
	pin := &s.lease.baiduScheduledAccount
	if pin.CompareAndSwap(nil, &account) {
		return true
	}
	fixed := pin.Load()
	return fixed != nil && *fixed == account
}

func (s *BaiduScheduledSource) verifyWriteAccount(ctx context.Context) error {
	if !s.c.baiduBatchWritable() {
		return ErrScope
	}
	// Unsaved native jobs retain their previous behavior. Saved native
	// pairs and all relayed jobs must use the account already verified.
	if s.c.baiduUpload.currentData == nil && s.writeAccount == "" {
		return nil
	}
	if s.writeAccount == "" {
		return ErrScope
	}
	_, err := s.PresetAccount(ctx)
	return err
}

// checkTransfer rechecks the account pinned to a scheduled write, not
// merely the still-live local lease. Keep the final local check after the
// account round trip. Manual and unbound native actions add no remote reads.
func (s *BaiduScheduledSource) checkTransfer(ctx context.Context, local func(context.Context) error) error {
	if s.writeAccount != "" {
		if !baiduScheduledAllowed(ctx) || !s.c.baiduUploadReady() {
			return ErrScope
		}
		if err := s.verifyWriteAccount(ctx); err != nil {
			return err
		}
	}
	return local(ctx)
}

// PresetAccount is called for an explicit save, resume or account-bound write job. The numeric
// identifier is minimized to a hash scoped to this app and configured path.
func (s *BaiduScheduledSource) PresetAccount(ctx context.Context) (string, error) {
	r, err := s.reader(ctx)
	c, ok := r.(*BaiduApprovedCatalog)
	if err != nil || !ok || !s.c.baiduUploadReady() {
		return "", ErrScope
	}
	call, cancel := browserOperation(ctx, s.lease.ctx)
	defer cancel()
	key, err := c.baiduAccountBinding(call, s.c.baiduUpload.app)
	if errors.Is(err, ErrBaiduGrant) {
		// Admission may run before a worker exists to retire this lease.
		// Never let a delayed denial invalidate a new directory approval.
		s.c.mu.Lock()
		defer s.c.mu.Unlock()
		if s.c.lease != s.lease || call.Err() != nil {
			return "", ErrScope
		}
		s.c.clear()
		return "", err
	}
	if err != nil || !s.Active() || !s.c.baiduUploadReady() {
		return "", ErrScope
	}
	if s.writeAccount != "" && key != s.writeAccount {
		return "", errors.Join(ErrScope, ErrBaiduPairAccountChanged)
	}
	return key, nil
}

func (c *BaiduApprovedCatalog) baiduAccountBinding(call context.Context, app string) (string, error) {
	if call.Err() != nil || !providerID.MatchString(app) {
		return "", ErrScope
	}
	q := url.Values{"method": {"uinfo"}, "access_token": {c.token}}
	req, err := http.NewRequestWithContext(call, http.MethodGet, c.base+"/rest/2.0/xpan/nas?"+q.Encode(), nil)
	if err != nil {
		return "", ErrScope
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", ErrProvider
	}
	var out struct {
		Errno *int  `json:"errno"`
		UK    int64 `json:"uk"`
	}
	if err = readJSON(resp, &out); err != nil || out.Errno == nil || call.Err() != nil {
		return "", ErrScope
	}
	// Match the directory roster and metadata paths. An unavailable UK
	// does not by itself mean the grant has been rejected.
	if baiduGrantRejected(out.Errno) {
		return "", ErrBaiduGrant
	}
	if *out.Errno != 0 || out.UK <= 0 {
		return "", ErrScope
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("happy-baidu-preset-v1\x00"+app+"\x00"+c.folder+"\x00"+strconv.FormatInt(out.UK, 10)))), nil
}
