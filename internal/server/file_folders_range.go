package server

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	fb "happy.local/happy/internal/filebrowser"
)

const folderDownloadHeader = "X-Happy-Folder-Download"

type folderRangeRequest struct {
	rangeValue string
	ifRange    string
}

func parseFolderRangeRequest(r *http.Request) (fb.FolderDownloadRequest, folderRangeRequest, bool) {
	var input fb.FolderDownloadRequest
	var selection folderRangeRequest
	encoded := r.Header.Values(folderDownloadHeader)
	ranges, validators := r.Header.Values("Range"), r.Header.Values("If-Range")
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(encoded) != 1 || len(ranges) > 1 || len(validators) > 1 ||
		len(encoded[0]) > base64.RawURLEncoding.EncodedLen(fb.MaxRequestBytes) {
		return input, selection, false
	}
	if len(r.Header.Values("Origin")) != 0 && !sameFolderRangeOrigin(r) {
		return input, selection, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded[0])
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded[0] || fb.DecodeExact(raw, &input) != nil {
		return input, selection, false
	}
	if len(ranges) == 1 {
		if len(ranges[0]) == 0 || len(ranges[0]) > 128 {
			return input, selection, false
		}
		selection.rangeValue = ranges[0]
	}
	if len(validators) == 1 {
		if len(validators[0]) == 0 || len(validators[0]) > 256 {
			return input, selection, false
		}
		selection.ifRange = validators[0]
	}
	return input, selection, true
}

// Host was checked against the management origin before selecting the route.
func sameFolderRangeOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && origins[0] == "https://"+r.Host
}

type folderRange struct {
	start, end int64 // half-open
	partial    bool
}

func (r folderRange) header(size int64) string {
	return fmt.Sprintf("bytes %d-%d/%d", r.start, r.end-1, size)
}

func folderETag(parent string, item fb.Item) string {
	key := fmt.Sprintf("happy-folder-range/v1:%s:%s:%d:%s", parent, item.ID, item.Revision, item.SHA256)
	return fmt.Sprintf(`"%x"`, sha256.Sum256([]byte(key)))
}

func selectFolderRange(header, condition, etag string, size int64) (folderRange, bool) {
	full := folderRange{end: size}
	if header == "" || condition != "" && condition != etag {
		return full, true
	}
	unit, spec, ok := strings.Cut(header, "=")
	if !ok || unit == "" {
		return folderRange{}, false
	}
	if !strings.EqualFold(unit, "bytes") {
		return full, true
	}
	left, right, ok := strings.Cut(spec, "-")
	if !ok || size == 0 {
		return folderRange{}, false
	}
	if left == "" {
		suffix, ok := parseRangePosition(right)
		if !ok || suffix == 0 {
			return folderRange{}, false
		}
		return folderRange{start: size - min(suffix, size), end: size, partial: true}, true
	}
	start, ok := parseRangePosition(left)
	if !ok || start >= size {
		return folderRange{}, false
	}
	end := size
	if right != "" {
		last, ok := parseRangePosition(right)
		if !ok || last < start {
			return folderRange{}, false
		}
		end = min(last, size-1) + 1
	}
	return folderRange{start: start, end: end, partial: true}, true
}

func parseRangePosition(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}
