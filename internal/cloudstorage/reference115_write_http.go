package cloudstorage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// Only an owned reference profile can create this peer. It never configures
// service-provider endpoints, reuses a download URL for writes or redirects.
type reference115WriteHTTP struct {
	r      *reference115Read
	active func() bool
}

func (h reference115WriteHTTP) allowed(ctx context.Context) bool {
	return ctx.Err() == nil && (h.active == nil || h.active())
}

func (h reference115WriteHTTP) mutate(ctx context.Context, action string, a reference115Attempt) (*http.Response, error) {
	if !h.allowed(ctx) || !a.valid() || a.Folder != h.r.folder {
		return nil, ErrScope
	}
	data, e := json.Marshal(a)
	if e != nil {
		return nil, ErrInvalid
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, h.r.api+"/owned-reference/115/write/"+action, bytes.NewReader(data))
	if e != nil {
		return nil, ErrProvider
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+h.r.token)
	req.Header.Set("Content-Type", "application/json")
	if action == "publish" {
		req.Header.Set("If-None-Match", "*")
	}
	if !h.allowed(ctx) {
		return nil, ErrScope
	}
	res, e := h.r.http.Do(req)
	// Only this Bearer-authenticated metadata origin can retire the
	// directory grant. A 401 from the independent media PUT cannot.
	if e == nil && res.StatusCode == http.StatusUnauthorized {
		res.Body.Close()
		return nil, Err115Expired
	}
	return res, e
}
func (h reference115WriteHTTP) stage(ctx context.Context, a reference115Attempt, data []byte) error {
	res, e := h.mutate(ctx, "allocate", a)
	if errors.Is(e, Err115Expired) {
		return Err115Expired
	}
	if e != nil {
		return ErrProvider
	}
	var reply struct {
		Attempt string `json:"attempt"`
		Folder  string `json:"folder"`
		URL     string `json:"url"`
	}
	if e = readJSON(res, &reply); e != nil || reply.Attempt != a.ID || reply.Folder != a.Folder {
		return ErrIncomplete
	}
	u, e := url.Parse(reply.URL)
	if e != nil || u.Scheme != "https" || u.Scheme+"://"+u.Host != h.r.bytes || u.User != nil || u.Opaque != "" ||
		u.EscapedPath() != "/owned115-stage/"+a.ID || u.ForceQuery || u.Fragment != "" {
		return ErrScope
	}
	values, e := url.ParseQuery(u.RawQuery)
	if e != nil || len(values) != 1 || len(values["ticket"]) != 1 || !providerID.MatchString(values.Get("ticket")) || !h.allowed(ctx) {
		return ErrScope
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if e != nil {
		return ErrProvider
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/octet-stream")
	if !h.allowed(ctx) {
		return ErrScope
	}
	res, e = h.r.http.Do(req)
	if e != nil {
		return ErrProvider
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNonAuthoritativeInfo {
		return err115CallbackNotConfirmed
	}
	if res.StatusCode != http.StatusNoContent {
		return ErrIncomplete
	}
	return nil
}
func (h reference115WriteHTTP) publishAbsent(ctx context.Context, a reference115Attempt) error {
	res, e := h.mutate(ctx, "publish", a)
	if errors.Is(e, Err115Expired) {
		return Err115Expired
	}
	if e != nil {
		return ErrProvider
	}
	if res.StatusCode == http.StatusConflict {
		// A 409 without the exact attempt and conflict reason is ambiguous.
		res.StatusCode = http.StatusOK
		var conflict struct {
			Attempt string `json:"attempt"`
			Folder  string `json:"folder"`
			Name    string `json:"name"`
			Reason  string `json:"reason"`
		}
		if readJSON(res, &conflict) == nil && conflict.Attempt == a.ID && conflict.Folder == a.Folder && conflict.Name == a.Name && conflict.Reason == "directory-name-held" {
			return err115DirectoryNameConflict
		}
		return ErrIncomplete
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return ErrIncomplete
	}
	return nil
}
func (h reference115WriteHTTP) lookupAttempt(ctx context.Context, a reference115Attempt) (out reference115Publication, err error) {
	if !h.allowed(ctx) {
		return out, ErrScope
	}
	err = h.r.meta(ctx, "write/result", url.Values{"folder": {a.Folder}, "attempt": {a.ID}}, &out)
	return
}
func (h reference115WriteHTTP) readPublished(ctx context.Context, p reference115Publication) (Download, error) {
	if !h.allowed(ctx) || p.Folder != h.r.folder {
		return Download{}, ErrScope
	}
	return h.r.Download(ctx, p.Entry.ID)
}
