package davsource

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

var ErrRenameConflict = errors.New("dav_source_rename_conflict")

// RenameNativeFile moves one reviewed regular file within its own directory.
// The origin must atomically enforce If-Match and Overwrite: F on MOVE.
func RenameNativeFile(parent context.Context, endpoint string, folder []string, from, to string, ca *x509.Certificate, credential *Credentials, expected [32]byte, match string, privateLAN bool, pinned ...string) error {
	return MoveNativeFile(parent, endpoint, folder, folder, from, to, ca, credential, expected, match, nil, privateLAN, pinned...)
}

// MoveNativeFile uses exactly one conditional MOVE in a fixed, registered
// collection. There is no copy/delete fallback or transfer across sources.
// A trusted provider must enforce both preconditions atomically.
func MoveNativeFile(parent context.Context, endpoint string, folder, destinationFolder []string, from, to string, ca *x509.Certificate, credential *Credentials, expected [32]byte, match string, preMove func() error, privateLAN bool, pinned ...string) error {
	fold := cases.Fold()
	equivalent := func(a, b string) bool { return fold.String(norm.NFC.String(a)) == fold.String(norm.NFC.String(b)) }
	cross := !slices.Equal(folder, destinationFolder)
	if credential == nil || !StrongETag(match) || !listSegment(from) ||
		ambiguousSegment.MatchString(from) || !validUnambiguousSegment(to) ||
		!cross && equivalent(from, to) || cross && slices.EqualFunc(folder, destinationFolder, equivalent) {
		return ErrInput
	}
	if cross {
		for _, part := range destinationFolder {
			if !validUnambiguousSegment(part) {
				return ErrInput
			}
		}
	}
	u, transport, err := nativeTransport(parent, endpoint, ca, privateLAN, pinned...)
	if err != nil {
		return err
	}
	defer transport.CloseIdleConnections()
	source, destination := *u, *u
	if selectFolder(&source, folder) != nil || selectFolder(&destination, destinationFolder) != nil {
		return ErrInput
	}
	source.Path += from
	source.RawPath = ""
	destination.Path += to
	destination.RawPath = ""
	if len(source.EscapedPath()) > 3072 || len(destination.EscapedPath()) > 3072 {
		return ErrInput
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	rows, err := ListNativeFolderWithETags(ctx, endpoint, folder, ca, credential, privateLAN, pinned...)
	if err != nil {
		return err
	}
	verified := false
	for _, row := range rows {
		if !cross && equivalent(row.Name, to) {
			return ErrRenameConflict
		}
		if row.Name == from && !row.Directory && row.ETag == match {
			verified = true
		}
	}
	if !verified {
		return ErrRevisionChanged
	}
	if cross {
		targets, err := ListNativeFolder(ctx, endpoint, destinationFolder, ca, credential, privateLAN, pinned...)
		if err != nil {
			return err
		}
		for _, row := range targets {
			if equivalent(row.Name, to) {
				return ErrRenameConflict
			}
		}
	}
	if err = FetchNativeFolderIfMatch(ctx, endpoint, folder, from, ca, credential, expected, match, io.Discard, privateLAN, pinned...); err != nil {
		return err
	}
	send := func(method string) (int, error) {
		req, err := http.NewRequestWithContext(ctx, method, source.String(), nil)
		if err != nil {
			return 0, err
		}
		if err = credential.bind(req, endpoint, ca, privateLAN, pinned...); err != nil {
			return 0, err
		}
		if method == "MOVE" {
			req.Header.Set("Destination", destination.String())
			req.Header.Set("Overwrite", "F")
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
	if preMove != nil {
		if err := preMove(); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	code, err := send("MOVE")
	switch {
	case err != nil:
		return ErrWriteUnconfirmed
	case code == http.StatusPreconditionFailed || code == http.StatusConflict || code == http.StatusLocked:
		return ErrRenameConflict
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrAccessDenied
	case code != http.StatusCreated:
		return ErrWriteUnconfirmed
	}
	if err = FetchNativeFolder(ctx, endpoint, destinationFolder, to, ca, credential, expected, io.Discard, privateLAN, pinned...); err != nil {
		return ErrWriteUnconfirmed
	}
	if code, err = send(http.MethodHead); err != nil || code != http.StatusNotFound {
		return ErrWriteUnconfirmed
	}
	return nil
}
