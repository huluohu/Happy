package dlnaservice

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const maxSubscriptions = 16

// GENA is enabled only for exact callback IP:ports approved in Config.EventTargets.
// No DNS, redirects, proxy environment, credentials, path traversal or callback
// destination supplied merely by an untrusted control point can widen that grant.
type subscription struct {
	sid, service, callback string
	source                 netip.Addr
	expiry                 time.Time
}

func (s *Service) eventCallback(raw string) (string, bool) {
	if len(raw) < 3 || len(raw) > 512 || raw[0] != '<' || raw[len(raw)-1] != '>' {
		return "", false
	}
	u, e := url.Parse(raw[1 : len(raw)-1])
	if e != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Path == "" || path.Clean(u.Path) != u.Path || strings.Contains(u.Path, "\\") {
		return "", false
	}
	a, e := netip.ParseAddrPort(u.Host)
	if e != nil {
		return "", false
	}
	for _, approved := range s.cfg.EventTargets {
		if a == approved {
			return u.String(), true
		}
	}
	return "", false
}
func timeoutSeconds(raw string) (int, bool) {
	if raw == "" || raw == "Second-infinite" {
		return 1800, true
	}
	if !strings.HasPrefix(raw, "Second-") {
		return 0, false
	}
	v, e := strconv.Atoi(strings.TrimPrefix(raw, "Second-"))
	if e != nil || v < 1 {
		return 0, false
	}
	if v > 1800 {
		v = 1800
	}
	return v, true
}
func (s *Service) purgeSubscriptions(now time.Time) {
	for sid, sub := range s.subscriptions {
		if !sub.expiry.After(now) {
			delete(s.subscriptions, sid)
		}
	}
}
func (s *Service) events(w http.ResponseWriter, r *http.Request) {
	if r.Method != "SUBSCRIBE" && r.Method != "UNSUBSCRIBE" {
		w.Header().Set("Allow", "SUBSCRIBE, UNSUBSCRIBE")
		http.Error(w, "method", 405)
		return
	}
	if len(s.cfg.EventTargets) == 0 {
		http.Error(w, "GENA callback destinations not approved", 501)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "body not accepted", 400)
		return
	}
	for _, key := range []string{"SID", "NT", "CALLBACK", "TIMEOUT"} {
		if len(r.Header.Values(key)) > 1 {
			http.Error(w, "duplicate header", 400)
			return
		}
	}
	service := strings.TrimPrefix(r.URL.Path, "/upnp/event/")
	source, _ := netip.ParseAddrPort(r.RemoteAddr)
	sid := r.Header.Get("SID")
	s.eventsMu.Lock()
	s.purgeSubscriptions(time.Now())
	defer s.eventsMu.Unlock()
	if sid != "" {
		if r.Header.Get("NT") != "" || r.Header.Get("CALLBACK") != "" {
			http.Error(w, "incompatible subscription headers", 400)
			return
		}
		sub, ok := s.subscriptions[sid]
		if !ok || sub.service != service || sub.source != source.Addr() {
			http.Error(w, "subscription not found", 412)
			return
		}
		if r.Method == "UNSUBSCRIBE" {
			if r.Header.Get("TIMEOUT") != "" {
				http.Error(w, "timeout not accepted", 400)
				return
			}
			delete(s.subscriptions, sid)
			w.WriteHeader(200)
			return
		}
		seconds, ok := timeoutSeconds(r.Header.Get("TIMEOUT"))
		if !ok {
			http.Error(w, "invalid timeout", 400)
			return
		}
		sub.expiry = time.Now().Add(time.Duration(seconds) * time.Second)
		s.subscriptions[sid] = sub
		w.Header().Set("SID", sid)
		w.Header().Set("TIMEOUT", fmt.Sprint("Second-", seconds))
		w.WriteHeader(200)
		return
	}
	if r.Method == "UNSUBSCRIBE" {
		http.Error(w, "SID required", 412)
		return
	}
	if r.Header.Get("NT") != "upnp:event" {
		http.Error(w, "event type required", 412)
		return
	}
	callback, ok := s.eventCallback(r.Header.Get("CALLBACK"))
	if !ok {
		http.Error(w, "callback not approved", 412)
		return
	}
	seconds, ok := timeoutSeconds(r.Header.Get("TIMEOUT"))
	if !ok {
		http.Error(w, "invalid timeout", 400)
		return
	}
	if len(s.subscriptions) >= maxSubscriptions {
		http.Error(w, "subscription limit", 503)
		return
	}
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		http.Error(w, "subscription unavailable", 503)
		return
	}
	nonce[6] = (nonce[6] & 0x0f) | 0x40
	nonce[8] = (nonce[8] & 0x3f) | 0x80
	sid = fmt.Sprintf("uuid:%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])
	sub := subscription{sid: sid, service: service, callback: callback, source: source.Addr(), expiry: time.Now().Add(time.Duration(seconds) * time.Second)}
	s.subscriptions[sid] = sub
	w.Header().Set("SID", sid)
	w.Header().Set("TIMEOUT", fmt.Sprint("Second-", seconds))
	w.WriteHeader(200)
	_ = http.NewResponseController(w).Flush()
	s.workers.Add(1)
	go s.initialEvent(sub)
}
func (s *Service) eventProperties(service string) string {
	if service == "content" {
		return `<e:property><SystemUpdateID>` + fmt.Sprint(s.idx.updateID) + `</SystemUpdateID></e:property>`
	}
	v, _ := s.perform("GetProtocolInfo", nil)
	return `<e:property><SourceProtocolInfo>` + esc(v["Source"]) + `</SourceProtocolInfo></e:property><e:property><SinkProtocolInfo></SinkProtocolInfo></e:property><e:property><CurrentConnectionIDs>0</CurrentConnectionIDs></e:property>`
}
func (s *Service) initialEvent(sub subscription) {
	defer s.workers.Done()
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	select {
	case s.eventSlots <- struct{}{}:
		defer func() { <-s.eventSlots }()
	case <-ctx.Done():
		return
	}
	s.eventsMu.Lock()
	current, ok := s.subscriptions[sub.sid]
	active := ok && current.expiry.After(time.Now())
	s.eventsMu.Unlock()
	if !active {
		return
	}
	body := `<?xml version="1.0"?><e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">` + s.eventProperties(sub.service) + `</e:propertyset>`
	req, e := http.NewRequestWithContext(ctx, "NOTIFY", sub.callback, strings.NewReader(body))
	if e != nil {
		return
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("NT", "upnp:event")
	req.Header.Set("NTS", "upnp:propchange")
	req.Header.Set("SID", sub.sid)
	req.Header.Set("SEQ", "0")
	resp, e := s.eventClient.Do(req)
	if e == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return
		}
	}
	s.eventsMu.Lock()
	delete(s.subscriptions, sub.sid)
	s.eventsMu.Unlock()
}
