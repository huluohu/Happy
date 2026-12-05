package davsource

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"time"
)

const MaxNativeCreateBytes = 8 << 20

var (
	ErrFileExists       = errors.New("dav_source_file_exists")
	ErrWriteUnconfirmed = errors.New("dav_source_write_unconfirmed")
)

// CreateNativeFile targets one reviewed origin. No-overwrite depends on the
// origin atomically enforcing HTTP If-None-Match; HEAD alone is not a lock.
// Once PUT starts, uncertainty is reported without rollback or retry.
func CreateNativeFile(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, data []byte, expected [32]byte, privateLAN bool, pinned ...string) error {
	return CreateNativeFileChecked(parent, endpoint, folder, name, ca, credentials, data, expected, nil, privateLAN, pinned...)
}

// CreateNativeFileChecked offers the caller a last authority check after a
// missing-file HEAD and before the only conditional PUT.
func CreateNativeFileChecked(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, data []byte, expected [32]byte, preWrite func() error, privateLAN bool, pinned ...string) error {
	if credentials == nil || !listSegment(name) || (len(folder) != 0 && ambiguousSegment.MatchString(name)) {
		return ErrInput
	}
	if len(data) > MaxNativeCreateBytes {
		return ErrSize
	}
	if sha256.Sum256(data) != expected {
		return ErrChecksum
	}
	u, transport, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	if err = selectFolder(u, folder); err != nil {
		return err
	}
	u.Path += name
	u.RawPath = ""
	ctx, cancel := context.WithTimeout(parent, 24*time.Second)
	defer cancel()
	roundTrip := func(method string, body io.Reader) (int, error) {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return 0, ErrInput
		}
		if err = credentials.bind(req, endpoint, ca, privateLAN, pinned...); err != nil {
			return 0, err
		}
		if method == http.MethodPut {
			req.Header.Set("If-None-Match", "*")
			req.Header.Set("Content-Type", "application/octet-stream")
			req.GetBody = nil
		}
		response, err := transport.RoundTrip(req)
		if err != nil {
			return 0, ErrUnavailable
		}
		defer response.Body.Close()
		return response.StatusCode, nil
	}
	code, err := roundTrip(http.MethodHead, nil)
	switch {
	case err != nil:
		return err
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrAccessDenied
	case code >= 200 && code < 300:
		return ErrFileExists
	case code != http.StatusNotFound:
		return ErrUnavailable
	}
	if preWrite != nil {
		if err := preWrite(); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	code, err = roundTrip(http.MethodPut, bytes.NewReader(data))
	switch {
	case err != nil:
		return ErrWriteUnconfirmed
	case code == http.StatusPreconditionFailed:
		return ErrFileExists
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrAccessDenied
	case code != http.StatusCreated:
		return ErrWriteUnconfirmed
	}
	if err = FetchNativeFolder(ctx, endpoint, folder, name, ca, credentials, expected, io.Discard, privateLAN, pinned...); err != nil {
		return ErrWriteUnconfirmed
	}
	return nil
}
