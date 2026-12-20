package cloudstorage

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const baiduEnrollmentLimit = 18 << 10

type baiduEnrollmentWire struct {
	Version    int    `json:"version"`
	Selection  string `json:"selection"`
	Profile    []byte `json:"profile"`
	AppKey     []byte `json:"appKey"`
	ProfileSHA string `json:"profileSha256"`
	AppSHA     string `json:"appKeySha256"`
}

func readBaiduEnrollmentFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, ErrInvalid
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > baiduEnrollmentLimit {
		return nil, ErrInvalid
	}
	raw := make([]byte, int(n))
	if _, err := io.ReadFull(r, raw); err != nil {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}

func writeBaiduEnrollmentFrame(w io.Writer, raw []byte) error {
	if len(raw) == 0 || len(raw) > baiduEnrollmentLimit {
		return ErrInvalid
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	if n, err := w.Write(header[:]); err != nil || n != len(header) {
		return ErrProvider
	}
	if n, err := w.Write(raw); err != nil || n != len(raw) {
		return ErrProvider
	}
	return nil
}

// serveBaiduEnrollmentPipe serves one local connection already authorized by
// the listener's fixed socket path, file identity and service peer policy.
// The bounded frame is not a grant or provider response. The supplied
// stage callback must independently consume a live owner's selection.
func serveBaiduEnrollmentPipe(parent context.Context, conn net.Conn, stage func(context.Context, string, BaiduManagedReadOnlyMaterial) bool) {
	defer conn.Close()
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if due, ok := ctx.Deadline(); !ok || conn.SetDeadline(due) != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	raw, err := readBaiduEnrollmentFrame(conn)
	if err != nil {
		return
	}
	defer clear(raw)
	ticket, material, ok := decodeBaiduEnrollment(raw, 1)
	result := "inactive\n"
	if ok && stage != nil && ctx.Err() == nil && stage(ctx, ticket, material) {
		result = "staged\n"
	}
	_, _ = io.WriteString(conn, result)
}

func decodeBaiduEnrollment(raw []byte, version int) (ticket string, material BaiduManagedReadOnlyMaterial, ok bool) {
	var input baiduEnrollmentWire
	defer func() { clear(input.Profile); clear(input.AppKey) }()
	fields := map[string]bool{"version": true, "selection": true, "profile": true, "appKey": true, "profileSha256": true, "appKeySha256": true}
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) ||
		jsonbound.DecodeObject(raw, fields, &input) != nil || input.Version != version || len(input.Selection) != 43 {
		return "", material, false
	}
	key, err := base64.RawURLEncoding.DecodeString(input.Selection)
	defer clear(key)
	if err != nil || len(key) != 32 || base64.RawURLEncoding.EncodeToString(key) != input.Selection {
		return "", material, false
	}
	material, err = DecodeBaiduManagedReadOnlyMaterial(input.Profile, input.AppKey, input.ProfileSHA, input.AppSHA)
	return input.Selection, material, err == nil
}
