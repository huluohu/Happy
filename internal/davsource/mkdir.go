package davsource

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"time"
)

var ErrCollectionRejected = errors.New("dav_source_collection_rejected")

// MakeNativeCollection creates one new collection, never its parents. A
// successful receipt requires an exact collection entry in a separate listing.
func MakeNativeCollection(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, privateLAN bool, pinned ...string) error {
	return MakeNativeCollectionChecked(parent, endpoint, folder, name, ca, credentials, nil, privateLAN, pinned...)
}

// MakeNativeCollectionChecked refreshes the operation's approval immediately
// before the only create. An existing resource must never be replaced.
func MakeNativeCollectionChecked(parent context.Context, endpoint string, folder []string, name string, ca *x509.Certificate, credentials *Credentials, preWrite func() error, privateLAN bool, pinned ...string) error {
	if credentials == nil {
		return ErrInput
	}
	u, transport, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	leaf := append(slices.Clone(folder), name)
	if err = selectFolder(u, leaf); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "MKCOL", u.String(), nil)
	if err != nil {
		return ErrInput
	}
	if err = credentials.bind(req, endpoint, ca, privateLAN, pinned...); err != nil {
		return err
	}
	req.Header.Set("If-None-Match", "*")
	if preWrite != nil {
		if err := preWrite(); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return ErrWriteUnconfirmed
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrAccessDenied
	case http.StatusMethodNotAllowed, http.StatusConflict, http.StatusPreconditionFailed:
		return ErrCollectionRejected
	case http.StatusCreated:
	default:
		return ErrWriteUnconfirmed
	}
	rows, err := ListNativeFolder(ctx, endpoint, folder, ca, credentials, privateLAN, pinned...)
	if err != nil {
		return ErrWriteUnconfirmed
	}
	for _, row := range rows {
		if row.Directory && row.Name == name {
			return nil
		}
	}
	return ErrWriteUnconfirmed
}
