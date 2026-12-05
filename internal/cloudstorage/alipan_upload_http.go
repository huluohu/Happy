package cloudstorage

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// An owned protocol fixture. The signed part URL shape and exact write
// grant are asserted by the fixture, not accepted as a production contract.
type alipanOwnedHTTP struct {
	reader *alipanReadContract
	upload string
	active func() bool
}

func alipanOwnedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Port() != "" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
}

func newAlipanOwnedHTTP(r *alipanReadContract, upload string, active func() bool) (*alipanOwnedHTTP, error) {
	a, e := httpsOrigin(upload)
	if e != nil || r == nil || active == nil || !r.ownedWrite || a == r.api || a == r.content ||
		!alipanOwnedOrigin(a) || !alipanOwnedOrigin(r.api) || !alipanOwnedOrigin(r.content) {
		return nil, ErrScope
	}
	return &alipanOwnedHTTP{r, a, active}, nil
}

func (p *alipanOwnedHTTP) authorize(ctx context.Context) error {
	if ctx.Err() != nil || !p.active() {
		return ErrScope
	}
	if err := p.reader.checkGrant(ctx); err != nil {
		return err
	}
	if ctx.Err() != nil || !p.active() {
		return ErrScope
	}
	return nil
}

func (p *alipanOwnedHTTP) createAbsent(ctx context.Context, a alipanUploadIntent, count int) (alipanCreateFileReply, error) {
	var out alipanCreateFileReply
	if !a.valid() || a.Drive != p.reader.drive || a.Parent != p.reader.folder ||
		count != (a.Size+alipanOwnedPartBytes-1)/alipanOwnedPartBytes {
		return out, ErrScope
	}
	if e := p.authorize(ctx); e != nil {
		return out, e
	}
	parts := make([]map[string]int, count)
	for i := range parts {
		parts[i] = map[string]int{"part_number": i + 1}
	}
	e := p.reader.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/create", map[string]any{
		"drive_id": a.Drive, "parent_file_id": a.Parent, "name": a.Name, "size": a.Size,
		"type": "file", "check_name_mode": "refuse", "part_info_list": parts,
	}, &out)
	if e != nil {
		return alipanCreateFileReply{}, e
	}
	// Validate every URL before sending any bytes, not only the current part.
	b := alipanUploadBinding{out.Drive, out.File, out.Upload}
	for _, part := range out.Parts {
		if _, err := p.target(b, part); err != nil {
			return alipanCreateFileReply{}, err
		}
	}
	return out, nil
}

func (p *alipanOwnedHTTP) binding(b alipanUploadBinding) bool {
	if len(p.reader.folderChain) > 0 {
		if b.File == p.reader.folderRoot {
			return false
		}
		for _, row := range p.reader.folderChain {
			if b.File == row.ID {
				return false
			}
		}
	}
	return b.Drive == p.reader.drive && b.File != p.reader.folder && b.File != "root" &&
		providerID.MatchString(b.File) && providerID.MatchString(b.Upload)
}

func (p *alipanOwnedHTTP) target(b alipanUploadBinding, part alipanCreatePart) (*url.URL, error) {
	if !p.binding(b) || part.Number < 1 || part.Number > maxBinary/alipanOwnedPartBytes || len(part.URL) > 8192 {
		return nil, ErrScope
	}
	u, err := url.Parse(part.URL)
	want := fmt.Sprintf("/parts/%s/%s/%d", b.File, b.Upload, part.Number)
	if err != nil || u.Scheme+"://"+u.Host != p.upload || u.Path != want || u.RawPath != "" ||
		u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.Contains(u.Path, p.reader.token) {
		return nil, ErrScope
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 1 || len(q["fixture_sig"]) != 1 || !providerID.MatchString(q.Get("fixture_sig")) || strings.Contains(q.Get("fixture_sig"), p.reader.token) {
		return nil, ErrScope
	}
	return u, nil
}

func (p *alipanOwnedHTTP) putPart(ctx context.Context, b alipanUploadBinding, part alipanCreatePart, data []byte) error {
	u, err := p.target(b, part)
	if err != nil || len(data) == 0 || len(data) > alipanOwnedPartBytes {
		return ErrScope
	}
	if err := p.authorize(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if err != nil {
		return ErrInvalid
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.Itoa(len(data)))
	resp, err := p.reader.http.Do(req)
	if err != nil {
		return ErrProvider
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(resp.Header.Get("ETag")) == "" {
		return ErrProvider
	}
	_, err = io.CopyN(io.Discard, resp.Body, 1)
	if err != io.EOF {
		return ErrProvider
	}
	return nil
}

func (p *alipanOwnedHTTP) complete(ctx context.Context, b alipanUploadBinding) error {
	if !p.binding(b) {
		return ErrScope
	}
	if e := p.authorize(ctx); e != nil {
		return e
	}
	var out struct {
		Drive string `json:"drive_id"`
		File  string `json:"file_id"`
	}
	if e := p.reader.call(ctx, http.MethodPost, "/adrive/v1.0/openFile/complete", b, &out); e != nil {
		return e
	}
	if out.Drive != b.Drive || out.File != b.File {
		return ErrIncomplete
	}
	return nil
}

func (p *alipanOwnedHTTP) readback(ctx context.Context, id string) (Download, error) {
	if !p.active() || ctx.Err() != nil {
		return Download{}, ErrScope
	}
	return p.reader.Download(ctx, id)
}
