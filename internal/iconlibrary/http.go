package iconlibrary

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// AccessLease must validate the tracked current session, actual read/manage
// capability and durable subject, then hold the existing identity authorization
// lease THROUGH the callback. Origin/Host checks never replace that authority.
// Body parsing occurs before this lease, so slow uploads cannot hold identity locks.
type AccessLease func(*http.Request, func(Access) error) error
type handler struct {
	store        *Store
	origin, host string
	lease        AccessLease
	slots        chan struct{}
}

func NewHandler(s *Store, origin string, lease AccessLease) (http.Handler, error) {
	u, e := url.Parse(origin)
	if e != nil || s == nil || lease == nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, ErrInvalid
	}
	return &handler{store: s, origin: origin, host: u.Host, lease: lease, slots: make(chan struct{}, 4)}, nil
}
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'")
	write := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	problem := func(e error) {
		code := e.Error()
		status := 400
		switch e {
		case ErrForbidden:
			status = 403
		case ErrNotFound:
			status = 404
		case ErrConflict, ErrDuplicate, ErrExpired:
			status = 409
		case ErrCapacity:
			status = 429
		case ErrUncertain:
			status = 503
		case ErrInvalid:
		default:
			status = 403
			code = ErrForbidden.Error()
		}
		write(status, map[string]string{"code": code})
	}
	if r.Host != h.host {
		problem(ErrForbidden)
		return
	}
	if r.Method != "GET" && r.Header.Get("Origin") != h.origin {
		problem(ErrForbidden)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		problem(ErrCapacity)
		return
	}
	var operation func(Access) (any, error)
	var binary bool
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/api/icons":
			if r.URL.RawQuery != "" {
				problem(ErrInvalid)
				return
			}
			operation = func(a Access) (any, error) { return h.store.List(a) }
		case "/api/icons/image":
			q, e := url.ParseQuery(r.URL.RawQuery)
			if e != nil || len(q) != 2 || len(q["id"]) != 1 || len(q["hash"]) != 1 {
				problem(ErrInvalid)
				return
			}
			binary = true
			operation = func(a Access) (any, error) { return h.store.Image(a, q.Get("id"), q.Get("hash")) }
		case "/api/icons/preview-image":
			q, e := url.ParseQuery(r.URL.RawQuery)
			if e != nil || len(q) != 1 || len(q["planId"]) != 1 {
				problem(ErrInvalid)
				return
			}
			binary = true
			operation = func(a Access) (any, error) { return h.store.PreviewImage(a, q.Get("planId")) }
		default:
			problem(ErrNotFound)
			return
		}
	} else if r.Method == "POST" {
		if r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
			problem(ErrInvalid)
			return
		}
		media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || media != "application/json" || len(params) > 1 || (len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8")) {
			write(415, map[string]string{"code": "content_type"})
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 192<<10))
		if e != nil {
			problem(ErrInvalid)
			return
		}
		defer clear(raw)
		switch r.URL.Path {
		case "/api/icons/preview":
			var v struct {
				Version   *uint64  `json:"version"`
				Operation string   `json:"operation"`
				ID        string   `json:"id,omitempty"`
				Name      string   `json:"name,omitempty"`
				Tags      []string `json:"tags,omitempty"`
				Data      []byte   `json:"data,omitempty"`
			}
			if decodeExact(raw, &v) != nil || v.Version == nil {
				problem(ErrInvalid)
				return
			}
			operation = func(a Access) (any, error) {
				return h.store.Preview(a, Mutation{Version: *v.Version, Operation: v.Operation, ID: v.ID, Name: v.Name, Tags: v.Tags, Data: v.Data})
			}
		case "/api/icons/execute":
			var v struct {
				PlanID  string `json:"planId"`
				Key     string `json:"key"`
				Confirm bool   `json:"confirm"`
			}
			if decodeExact(raw, &v) != nil || !v.Confirm {
				problem(ErrInvalid)
				return
			}
			operation = func(a Access) (any, error) { return h.store.Execute(a, v.PlanID, v.Key) }
		case "/api/icons/receipt":
			var v struct {
				PlanID string `json:"planId"`
				Key    string `json:"key"`
			}
			if decodeExact(raw, &v) != nil {
				problem(ErrInvalid)
				return
			}
			operation = func(a Access) (any, error) { return h.store.Receipt(a, v.PlanID, v.Key) }
		case "/api/icons/cancel":
			var v struct {
				PlanID string `json:"planId"`
			}
			if decodeExact(raw, &v) != nil {
				problem(ErrInvalid)
				return
			}
			operation = func(a Access) (any, error) {
				e := h.store.Cancel(a, v.PlanID)
				return map[string]bool{"ok": e == nil}, e
			}
		default:
			problem(ErrNotFound)
			return
		}
	} else {
		write(405, map[string]string{"code": "method"})
		return
	}
	var result any
	e := h.lease(r, func(a Access) error { var err error; result, err = operation(a); return err })
	if e != nil {
		problem(e)
		return
	}
	if binary {
		a := result.(Asset)
		w.Header().Set("Content-Type", a.MediaType)
		w.Header().Set("Content-Disposition", "inline")
		w.WriteHeader(200)
		_, _ = w.Write(a.Data)
		return
	}
	write(200, result)
}
func (s *Store) Image(a Access, id, digest string) (Asset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, false) {
		return Asset{}, ErrForbidden
	}
	if s.closed {
		return Asset{}, ErrUncertain
	}
	for _, i := range s.builtins {
		if i.ID == id && i.Hash == digest {
			return clone(i.Asset), nil
		}
	}
	for _, r := range s.data.Records {
		if r.Owner == a.Subject && r.Item.ID == id && r.Item.Hash == digest {
			return clone(r.Item.Asset), nil
		}
	}
	return Asset{}, ErrNotFound
}
func (s *Store) PreviewImage(a Access, id string) (Asset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorized(a, true) {
		return Asset{}, ErrForbidden
	}
	if s.closed {
		return Asset{}, ErrUncertain
	}
	p, ok := s.plans[id]
	if !ok {
		return Asset{}, ErrNotFound
	}
	if p.Subject != a.Subject || p.Binding != a.Binding {
		return Asset{}, ErrForbidden
	}
	if !p.Plan.Expires.After(s.now()) {
		return Asset{}, ErrExpired
	}
	return clone(p.Plan.After.Asset), nil
}
