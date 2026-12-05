package davsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	DefaultNativeDownloadLimit int64 = 8 << 20
	MaxNativeDownloadLimit     int64 = 128 << 20
)

var (
	ErrSize            = errors.New("dav_source_size")
	ErrChecksum        = errors.New("dav_source_checksum")
	ErrRevisionChanged = errors.New("dav_source_revision_changed")
)

// FetchLoopbackChild writes bounded bytes to a caller-provided private staging
// sink. The caller must never publish the sink after an error. The child is a
// decoded name, never a path, and does not select a new authority.
func FetchLoopbackChild(parent context.Context, endpoint, name string, ca *x509.Certificate, expect [32]byte, staged io.Writer) error {
	return FetchLoopbackAuthorized(parent, endpoint, name, ca, nil, expect, staged)
}

func FetchLoopbackAuthorized(parent context.Context, endpoint, name string, ca *x509.Certificate, credentials *Credentials, expect [32]byte, staged io.Writer) error {
	return FetchNative(parent, endpoint, name, ca, credentials, expect, staged, false)
}

func FetchNative(parent context.Context, endpoint, name string, ca *x509.Certificate, credentials *Credentials, expect [32]byte, staged io.Writer, privateLAN bool, pinned ...string) error {
	return FetchNativeFolder(parent, endpoint, nil, name, ca, credentials, expect, staged, privateLAN, pinned...)
}

func FetchNativeFolder(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, expect [32]byte, staged io.Writer, privateLAN bool, pinned ...string) error {
	return fetchChild(parent, endpoint, folder, name, ca, credentials, &expect, "", DefaultNativeDownloadLimit, staged, privateLAN, pinned...)
}

// StrongETag admits one bounded, quoted visible ASCII entity tag; it never
// accepts a weak validator, a list, or the If-Match wildcard.
func StrongETag(tag string) bool {
	if len(tag) < 2 || len(tag) > 256 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for _, b := range []byte(tag[1 : len(tag)-1]) {
		if b < 0x21 || b > 0x7e || b == '"' {
			return false
		}
	}
	return true
}

// FetchNativeFolderIfMatch requires the origin to return the reviewed strong
// validator and still requires a separately known SHA-256 for publication.
func FetchNativeFolderIfMatch(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, expect [32]byte, match string, staged io.Writer, privateLAN bool, pinned ...string) error {
	if !StrongETag(match) {
		return ErrInput
	}
	return fetchChild(parent, endpoint, folder, name, ca, credentials, &expect, match, DefaultNativeDownloadLimit, staged, privateLAN, pinned...)
}

// FetchNativeFolderWithLimit is for an explicitly sized, independently hashed
// export to a private disk stage, not an in-memory management download.
func FetchNativeFolderWithLimit(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, expect [32]byte, match string, maxBytes int64, staged io.Writer, privateLAN bool, pinned ...string) error {
	if maxBytes < 1 || maxBytes > MaxNativeDownloadLimit || match != "" && !StrongETag(match) {
		return ErrInput
	}
	return fetchChild(parent, endpoint, folder, name, ca, credentials, &expect, match, maxBytes, staged, privateLAN, pinned...)
}

// ReadFilesChild buffers one bounded response for a managed download so an
// incomplete upstream response can never begin downstream publication.
func ReadFilesChild(parent context.Context, endpoint, name string, ca *x509.Certificate) ([]byte, error) {
	return ReadFilesChildAuthorized(parent, endpoint, name, ca, nil)
}

func ReadFilesChildAuthorized(parent context.Context, endpoint, name string, ca *x509.Certificate, credentials *Credentials) ([]byte, error) {
	return ReadNativeChild(parent, endpoint, name, ca, credentials, false)
}

func ReadNativeChild(parent context.Context, endpoint, name string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]byte, error) {
	return ReadNativeFolderChild(parent, endpoint, nil, name, ca, credentials, privateLAN, pinned...)
}

func ReadNativeFolderChild(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) ([]byte, error) {
	return ReadNativeFolderChildIfMatch(parent, endpoint, folder, name, ca, credentials, "", privateLAN, pinned...)
}

// ReadNativeFolderChildIfMatch stages a complete response and optionally binds
// a managed download to the source's strong version tag, not a content hash.
func ReadNativeFolderChildIfMatch(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, match string, privateLAN bool, pinned ...string) ([]byte, error) {
	if match != "" && !StrongETag(match) {
		return nil, ErrInput
	}
	var staged bytes.Buffer
	if err := fetchChild(parent, endpoint, folder, name, ca, credentials, nil, match, DefaultNativeDownloadLimit, &staged, privateLAN, pinned...); err != nil {
		return nil, err
	}
	return staged.Bytes(), nil
}

// StageNativeFolderChildVersion writes one fully framed, version-bound
// response into a private stage. This is not a separately known checksum:
// callers can record the observed hash but must discard the stage on error.
func StageNativeFolderChildVersion(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, match string, limit int64, stage io.Writer, privateLAN bool, pinned ...string) error {
	if !StrongETag(match) || limit < 1 || limit > DefaultNativeDownloadLimit {
		return ErrInput
	}
	return fetchChild(parent, endpoint, folder, name, ca, credentials, nil, match, limit, stage, privateLAN, pinned...)
}

func fetchChild(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, expect *[32]byte, match string, limit int64, staged io.Writer, privateLAN bool, pinned ...string) error {
	if !listSegment(name) || (len(folder) != 0 && ambiguousSegment.MatchString(name)) || staged == nil {
		return ErrInput
	}
	u, t, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return err
	}
	defer t.CloseIdleConnections()
	if err := selectFolder(u, folder); err != nil {
		return err
	}
	u.Path += name
	u.RawPath = "" // Escape exactly once when serializing the full selected path.
	deadline := 8 * time.Second
	if limit > DefaultNativeDownloadLimit {
		deadline = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, deadline)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ErrInput
	}
	if err := credentials.bind(r, endpoint, ca, privateLAN, pinned...); err != nil {
		return err
	}
	r.Header.Set("Accept-Encoding", "identity")
	if match != "" {
		r.Header.Set("If-Match", match)
	}
	res, err := t.RoundTrip(r)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return ErrAccessDenied
	}
	if match != "" && res.StatusCode == http.StatusPreconditionFailed {
		return ErrRevisionChanged
	}
	if res.StatusCode != http.StatusOK {
		return ErrUnavailable
	}
	if match != "" {
		tags := res.Header.Values("ETag")
		if len(tags) != 1 || tags[0] != match {
			return ErrRevisionChanged
		}
	}
	coding := res.Header.Values("Content-Encoding")
	if len(coding) > 1 || len(coding) == 1 && !strings.EqualFold(coding[0], "identity") || res.Header.Get("Content-Range") != "" {
		return ErrResponse
	}
	if res.ContentLength > limit {
		return ErrSize
	}
	if expect == nil && res.ContentLength < 0 && (len(res.TransferEncoding) != 1 || res.TransferEncoding[0] != "chunked") {
		return ErrResponse
	}
	hash := sha256.New()
	if expect != nil {
		staged = io.MultiWriter(staged, hash)
	}
	n, err := io.Copy(staged, io.LimitReader(res.Body, limit+1))
	if err != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if n > limit {
		return ErrSize
	}
	if res.ContentLength >= 0 && n != res.ContentLength {
		return ErrUnavailable
	}
	if expect != nil && [32]byte(hash.Sum(nil)) != *expect {
		return ErrChecksum
	}
	return nil
}
