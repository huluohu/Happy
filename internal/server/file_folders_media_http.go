package server

import (
	"io"
	"net/http"
	"regexp"

	fb "happy.local/happy/internal/filebrowser"
)

const mountedMediaPreviewPath = "/api/files/folders/media-intake/preview"
const mountedMediaWritePath = "/api/files/folders/media-intake/write"
const mountedMediaCancelPath = "/api/files/folders/media-intake/cancel"
const mountedMediaReviewHeader = "X-Happy-Media-Review"

var mountedMediaJSON = regexp.MustCompile("^application/json(?:;[\t ]*charset=utf-8)?$")
var mountedMediaReviewIDWire = regexp.MustCompile("^[0-9a-f]{32}$")

// These framing checks never read the request body; no staged writer runs
// until a canonical media request and the exact owner review are admitted.
func mountedMediaHTTPShape(r *http.Request, origin string) (string, error) {
	bad := func(code string) (string, error) { return "", &fb.Error{Code: code} }
	present := func(h string) bool { _, ok := r.Header[http.CanonicalHeaderKey(h)]; return ok }
	if r.Method != http.MethodPost {
		return bad("files_method")
	}
	if r.TLS == nil || origin == "" || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin {
		return bad("files_forbidden")
	}
	if r.URL.IsAbs() || r.URL.Host != "" || r.URL.Opaque != "" ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path ||
		present("Trailer") || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		return bad("files_invalid")
	}
	if sites := r.Header.Values("Sec-Fetch-Site"); len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin") {
		return bad("files_forbidden")
	}
	if present("Range") || present("If-Range") {
		return bad("files_range")
	}
	if present("Content-Encoding") {
		return bad("files_media")
	}
	id, media := r.Header.Values(mountedMediaReviewHeader), r.Header.Values("Content-Type")
	switch r.URL.Path {
	case mountedMediaPreviewPath:
		if r.Body == nil || r.ContentLength <= 0 || present(mountedMediaReviewHeader) {
			return bad("files_invalid")
		}
		if r.ContentLength > fb.MaxRequestBytes {
			return bad("files_size")
		}
		if len(media) != 1 || !mountedMediaJSON.MatchString(media[0]) {
			return bad("files_media")
		}
		return "", nil
	case mountedMediaCancelPath:
		if r.ContentLength != 0 || present("Content-Type") {
			return bad("files_invalid")
		}
	case mountedMediaWritePath:
		if r.Body == nil || r.ContentLength <= fb.MaxFolderUploadBytes || r.ContentLength > fb.MaxMountedFolderMediaBytes {
			return bad("files_size")
		}
		if len(media) != 1 || media[0] != "application/octet-stream" {
			return bad("files_media")
		}
	default:
		return bad("files_not_found")
	}
	if len(id) != 1 || !mountedMediaReviewIDWire.MatchString(id[0]) {
		return bad("files_invalid")
	}
	return id[0], nil
}

func readMountedMediaProposal(r io.Reader, length int64) (mountedMediaProposal, error) {
	var out mountedMediaProposal
	if length > fb.MaxRequestBytes {
		return out, &fb.Error{Code: "files_size"}
	}
	if r == nil || length <= 0 {
		return out, &fb.Error{Code: "files_invalid"}
	}
	raw, err := io.ReadAll(io.LimitReader(r, length+1))
	if err != nil || int64(len(raw)) != length || fb.DecodeExact(raw, &out) != nil {
		return mountedMediaProposal{}, &fb.Error{Code: "files_invalid"}
	}
	return out, nil
}
