package davsource

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Quota is the source's RFC 4331 observation, not a physical disk total
// or a promise that this user can write additional data.
type Quota struct {
	UsedBytes      uint64  `json:"usedBytes"`
	AvailableBytes *uint64 `json:"availableBytes,omitempty"`
	AvailableState string  `json:"availableState,omitempty"`
}

var ErrQuotaUnavailable = errors.New("dav_source_quota_unavailable")

const quotaRequest = `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:quota-available-bytes/><d:quota-used-bytes/></d:prop></d:propfind>`

// ReadNativeQuota reads only the two standardized quota properties of one
// folder in the already approved source. No traversal, write, or fallback.
func ReadNativeQuota(parent context.Context, endpoint string, folder []string, ca *x509.Certificate,
	credentials *Credentials, privateLAN bool, pinned ...string) (Quota, error) {
	var empty Quota
	u, transport, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return empty, err
	}
	defer transport.CloseIdleConnections()
	if err = selectFolder(u, folder); err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", u.String(), strings.NewReader(quotaRequest))
	if err != nil {
		return empty, ErrInput
	}
	if err = credentials.bind(req, endpoint, ca, privateLAN, pinned...); err != nil {
		return empty, err
	}
	req.Header.Set("Depth", "0")
	req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	res, err := transport.RoundTrip(req)
	if err != nil {
		return empty, ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return empty, ErrAccessDenied
	}
	if res.StatusCode != http.StatusMultiStatus {
		return empty, ErrUnavailable
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || ctx.Err() != nil {
		return empty, ErrUnavailable
	}
	if len(data) > limit {
		return empty, ErrResponse
	}
	return decodeQuota(u, data)
}

type quotaField struct {
	Text string `xml:",innerxml"`
}
type quotaGroup struct {
	Prop []struct {
		Used      []quotaField `xml:"DAV: quota-used-bytes"`
		Available []quotaField `xml:"DAV: quota-available-bytes"`
	} `xml:"DAV: prop"`
	Status []string `xml:"DAV: status"`
}
type quotaReply struct {
	XMLName   xml.Name `xml:"DAV: multistatus"`
	Responses []struct {
		Href   []string     `xml:"DAV: href"`
		Status []string     `xml:"DAV: status"`
		Groups []quotaGroup `xml:"DAV: propstat"`
	} `xml:"DAV: response"`
}

func decodeQuota(source *url.URL, data []byte) (Quota, error) {
	var out Quota
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var payload quotaReply
	if decoder.Decode(&payload) != nil || len(payload.Responses) != 1 {
		return Quota{}, ErrResponse
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if text, ok := token.(xml.CharData); err == nil && ok && len(bytes.TrimSpace(text)) == 0 {
			continue
		}
		return Quota{}, ErrResponse
	}
	result := payload.Responses[0]
	if len(result.Href) != 1 {
		return Quota{}, ErrResponse
	}
	name, _, directory, ok := location(source, result.Href[0])
	if !ok || name != "" || !directory {
		return Quota{}, ErrResponse
	}
	if len(result.Status) == 1 && len(result.Groups) == 0 {
		status := groupStatus(result.Status[0])
		if status == 401 || status == 403 {
			return Quota{}, ErrAccessDenied
		}
		if status >= 400 {
			return Quota{}, ErrUnavailable
		}
	}
	if len(result.Status) != 0 || len(result.Groups) == 0 || len(result.Groups) > 24 {
		return Quota{}, ErrResponse
	}
	var seen [2]bool
	var values [2]bool
	denied := false
	for _, group := range result.Groups {
		if len(group.Status) != 1 || len(group.Prop) != 1 {
			return Quota{}, ErrResponse
		}
		status := groupStatus(group.Status[0])
		if status == 0 {
			return Quota{}, ErrResponse
		}
		for i, fields := range [2][]quotaField{group.Prop[0].Used, group.Prop[0].Available} {
			if len(fields) == 0 {
				continue
			}
			if len(fields) != 1 || seen[i] {
				return Quota{}, ErrResponse
			}
			seen[i] = true
			if status == 401 || status == 403 {
				denied = true
			}
			if status != 200 {
				continue
			}
			raw := strings.TrimSpace(fields[0].Text)
			if i == 1 {
				switch raw {
				case "-1":
					out.AvailableState = "uncomputed"
				case "-2":
					out.AvailableState = "unknown"
				case "-3":
					out.AvailableState = "unlimited"
				}
				if out.AvailableState != "" {
					values[i] = true
					continue
				}
			}
			for j := range len(raw) {
				if raw[j] < '0' || raw[j] > '9' {
					return Quota{}, ErrResponse
				}
			}
			number, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				return Quota{}, ErrResponse
			}
			values[i] = true
			if i == 0 {
				out.UsedBytes = number
			} else {
				out.AvailableBytes = &number
			}
		}
	}
	if denied {
		return Quota{}, ErrAccessDenied
	}
	if !values[0] || !values[1] {
		return Quota{}, ErrQuotaUnavailable
	}
	return out, nil
}
