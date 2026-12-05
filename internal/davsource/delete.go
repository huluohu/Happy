package davsource

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"time"
)

// DeleteNativeFile is limited to a reviewed non-collection resource on a
// version-aware origin. The backup check is local and runs again before DELETE.
func DeleteNativeFile(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credential *Credentials, expected [32]byte, match string, checkBackup func() error, privateLAN bool, pinned ...string) error {
	if credential == nil || checkBackup == nil || !StrongETag(match) || !listSegment(name) || ambiguousSegment.MatchString(name) {
		return ErrInput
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
	if len(u.EscapedPath()) > 3072 {
		return ErrInput
	}
	if err = checkBackup(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 24*time.Second)
	defer cancel()
	rows, err := ListNativeFolderWithETags(ctx, endpoint, folder, ca, credential, privateLAN, pinned...)
	if err != nil {
		return err
	}
	verified := false
	for _, row := range rows {
		if row.Name == name && !row.Directory && row.ETag == match {
			verified = true
			break
		}
	}
	if !verified {
		return ErrRevisionChanged
	}
	if err = FetchNativeFolderIfMatch(ctx, endpoint, folder, name, ca, credential, expected, match, io.Discard, privateLAN, pinned...); err != nil {
		return err
	}
	if err = checkBackup(); err != nil {
		return err
	}
	send := func(method string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
		if err != nil {
			return 0, err
		}
		if err = credential.bind(req, endpoint, ca, privateLAN, pinned...); err != nil {
			return 0, err
		}
		if method == http.MethodDelete {
			req.Header.Set("If-Match", match)
		}
		res, err := transport.RoundTrip(req)
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		return res.StatusCode, nil
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	code, err := send(http.MethodDelete)
	switch {
	case err != nil:
		return ErrWriteUnconfirmed
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrAccessDenied
	case code == http.StatusPreconditionFailed:
		return ErrRevisionChanged
	case code != http.StatusNoContent && code != http.StatusOK:
		return ErrWriteUnconfirmed
	}
	if code, err = send(http.MethodHead); err != nil || code != http.StatusNotFound {
		return ErrWriteUnconfirmed
	}
	return nil
}
