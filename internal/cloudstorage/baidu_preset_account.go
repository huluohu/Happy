package cloudstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// PresetAccount is only called for an explicit save or resume. The numeric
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
	if err != nil || !s.Active() || !s.c.baiduUploadReady() {
		return "", ErrScope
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
	if err = readJSON(resp, &out); err != nil || out.Errno == nil || *out.Errno != 0 || out.UK <= 0 || call.Err() != nil {
		return "", ErrScope
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("happy-baidu-preset-v1\x00"+app+"\x00"+c.folder+"\x00"+strconv.FormatInt(out.UK, 10)))), nil
}
