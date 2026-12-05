package core

import (
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var errGRPCUnsupportedEncoding = errors.New("grpc_encoding_unsupported")

type grpcHeaderPhase uint8

const (
	grpcRequestHeaderPhase grpcHeaderPhase = iota
	grpcResponseHeaderPhase
	grpcResponseTrailerPhase
)

type grpcRequestHeaders struct {
	Path        string
	Header      http.Header
	Deadline    time.Time
	AcceptsGzip bool
}
type grpcTerminal struct {
	Status   uint8
	Message  string
	Metadata http.Header
}

var grpcPath = regexp.MustCompile(`^/([A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*/[A-Za-z_][A-Za-z_0-9]*$`)

func grpcHeaderSize(h http.Header, pseudo int) error {
	if pseudo < 0 || pseudo > 8192 {
		return errGRPCLimit
	}
	n := pseudo
	for k, vs := range h {
		for _, v := range vs {
			if len(k)+len(v)+32 > 8192-n {
				return errGRPCLimit
			}
			n += len(k) + len(v) + 32
		}
	}
	return nil
}
func grpcASCII(v string) bool {
	for _, c := range []byte(v) {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func grpcName(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
func grpcPrivate(k string) bool {
	if k == "cookie" || k == "set-cookie" || strings.HasPrefix(k, "x-happy-") || k == "forwarded" || strings.HasPrefix(k, "x-forwarded-") {
		return true
	}
	switch k {
	case "x-real-ip", "x-original-url", "x-rewrite-url", "x-original-host", "x-original-proto", "client-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "fastly-client-ip", "x-envoy-external-address":
		return true
	}
	return false
}

// Fold first so noncanonical Go map keys cannot bypass singleton checks.
func grpcFold(h http.Header) http.Header {
	o := make(http.Header)
	for k, vs := range h {
		k = strings.ToLower(k)
		o[k] = append(o[k], vs...)
	}
	return o
}
func grpcControl(k string) bool {
	switch k {
	case "host", "content-type", "te", "grpc-timeout", "grpc-encoding", "grpc-accept-encoding", "grpc-message-type", "grpc-status", "grpc-message", "grpc-status-details-bin":
		return true
	}
	return false
}
func grpcFilterHeaders(h http.Header, phase grpcHeaderPhase, pseudoBytes int) (http.Header, error) {
	if phase > grpcResponseTrailerPhase {
		return nil, errGRPCProtocol
	}
	if e := grpcHeaderSize(h, pseudoBytes); e != nil {
		return nil, e
	}
	folded := grpcFold(h)
	o := make(http.Header)
	for k, vs := range folded {
		if !grpcName(k) {
			return nil, errGRPCProtocol
		}
		switch k {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "trailer":
			return nil, errGRPCProtocol
		case "content-encoding", "expect":
			for _, v := range vs {
				if v != "" {
					return nil, errGRPCProtocol
				}
			}
			continue
		case "accept-encoding", "content-length":
			continue
		}
		if grpcPrivate(k) {
			continue
		}
		if grpcControl(k) {
			if len(vs) != 1 {
				return nil, errGRPCProtocol
			}
			v := vs[0]
			switch k {
			case "host":
				return nil, errGRPCProtocol
			case "content-type":
				if phase == grpcResponseTrailerPhase {
					return nil, errGRPCProtocol
				}
				if phase == grpcRequestHeaderPhase && !grpcContentType(v) {
					return nil, errGRPCProtocol
				}
			case "te":
				if phase != grpcRequestHeaderPhase || v != "trailers" {
					return nil, errGRPCProtocol
				}
			case "grpc-timeout":
				if phase != grpcRequestHeaderPhase {
					return nil, errGRPCProtocol
				}
				if _, _, e := grpcTimeout(vs); e != nil {
					return nil, e
				}
				continue
			case "grpc-encoding":
				if phase == grpcResponseTrailerPhase || !grpcName(v) {
					return nil, errGRPCProtocol
				}
				if v != "identity" && v != "gzip" {
					if phase == grpcRequestHeaderPhase {
						return nil, errGRPCUnsupportedEncoding
					}
					return nil, errGRPCProtocol
				}
			case "grpc-accept-encoding":
				if phase == grpcResponseTrailerPhase {
					return nil, errGRPCProtocol
				}
				gzip, ok := grpcGzipOffered(v)
				if !ok {
					return nil, errGRPCProtocol
				}
				if gzip {
					v = "identity,gzip"
				} else {
					v = "identity"
				}
				vs = []string{v}
			case "grpc-message-type":
				if phase != grpcRequestHeaderPhase || !grpcASCII(v) {
					return nil, errGRPCProtocol
				}
			case "grpc-status":
				if phase == grpcRequestHeaderPhase {
					return nil, errGRPCProtocol
				}
				if _, e := grpcStatus(v); e != nil {
					return nil, e
				}
			case "grpc-message":
				if phase == grpcRequestHeaderPhase || !grpcASCII(v) {
					return nil, errGRPCProtocol
				}
			case "grpc-status-details-bin":
				if phase == grpcRequestHeaderPhase {
					return nil, errGRPCProtocol
				}
				continue
			}
			o[http.CanonicalHeaderKey(k)] = append([]string(nil), vs...)
			continue
		}
		if strings.HasPrefix(k, "grpc-") {
			return nil, errGRPCProtocol
		}
		for _, v := range vs {
			if strings.HasSuffix(k, "-bin") {
				for _, part := range strings.Split(v, ",") {
					part = strings.Trim(part, " ")
					if strings.ContainsAny(part, "\r\n\t") {
						return nil, errGRPCProtocol
					}
					if _, e := base64.StdEncoding.Strict().DecodeString(part); e != nil {
						if _, e = base64.RawStdEncoding.Strict().DecodeString(part); e != nil {
							return nil, errGRPCProtocol
						}
					}
				}
			} else if !grpcASCII(v) {
				continue
			}
			key := http.CanonicalHeaderKey(k)
			o[key] = append(o[key], v)
		}
	}
	if e := grpcHeaderSize(o, pseudoBytes); e != nil {
		return nil, e
	}
	return o, nil
}

// Only advertise the compression algorithms the next hop and Happy share.
func grpcGzipOffered(v string) (gzip, ok bool) {
	if v == "" {
		return false, true
	}
	for _, coding := range strings.Split(v, ",") {
		coding = strings.Trim(coding, " \t")
		if !grpcName(coding) {
			return false, false
		}
		gzip = gzip || coding == "gzip"
	}
	return gzip, true
}
func grpcContentType(v string) bool { return v == "application/grpc" || v == "application/grpc+proto" }
func grpcValidateRequest(r *http.Request, s Spec, admittedAt time.Time) (grpcRequestHeaders, error) {
	var out grpcRequestHeaders
	authority, scheme := s.Listen, "http"
	if isGRPCFrontendTLS(s) {
		authority, scheme = s.HTTPHost, "https"
	}
	if r == nil || r.URL == nil || s.GRPC == nil || r.ProtoMajor != 2 || r.Method != "POST" || r.Host != authority || r.URL.IsAbs() || r.URL.Opaque != "" || r.URL.Host != "" || r.URL.User != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawFragment != "" || r.URL.RawPath != "" || !grpcPath.MatchString(r.URL.Path) || len(r.Trailer) != 0 {
		return out, errGRPCProtocol
	}
	if isGRPCFrontendTLS(s) {
		if r.TLS == nil || r.TLS.NegotiatedProtocol != "h2" || r.TLS.ServerName != grpcFrontendHost(s) {
			return out, errGRPCProtocol
		}
	} else if r.TLS != nil {
		return out, errGRPCProtocol
	}
	h := grpcFold(r.Header)
	if len(h["content-type"]) != 1 || !grpcContentType(h["content-type"][0]) || len(h["te"]) != 1 || h["te"][0] != "trailers" {
		return out, errGRPCProtocol
	}
	// Name + value + 32 for every pseudo field exposed by the request API.
	pseudo := len(":method") + len(r.Method) + 32 + len(":scheme") + len(scheme) + 32 + len(":authority") + len(r.Host) + 32 + len(":path") + len(r.URL.Path) + 32
	header, e := grpcFilterHeaders(r.Header, grpcRequestHeaderPhase, pseudo)
	if e != nil {
		return out, e
	}
	if header.Get("Grpc-Accept-Encoding") == "" {
		header.Set("Grpc-Accept-Encoding", "identity")
	}
	if e := grpcHeaderSize(header, pseudo); e != nil {
		return out, e
	}
	deadline, e := grpcDeadline(admittedAt, r.Context(), s.GRPC.MaxRPCSeconds, h["grpc-timeout"])
	if e != nil {
		return out, e
	}
	out = grpcRequestHeaders{Path: r.URL.Path, Header: header, Deadline: deadline, AcceptsGzip: header.Get("Grpc-Accept-Encoding") == "identity,gzip"}
	return out, nil
}
func grpcStatus(v string) (uint8, error) {
	n, e := strconv.Atoi(v)
	if e != nil || n < 0 || n > 16 || strconv.Itoa(n) != v {
		return 0, errGRPCProtocol
	}
	return uint8(n), nil
}
func grpcHTTPFallback(code int) uint8 {
	switch code {
	case 400:
		return 13
	case 401:
		return 16
	case 403:
		return 7
	case 404:
		return 12
	case 429, 502, 503, 504:
		return 14
	}
	return 2
}
func grpcResponseTerminal(statusCode int, header, trailer http.Header, bodyBytes int64, readErr error) (grpcTerminal, error) {
	var out grpcTerminal
	// Response pseudo :status is part of initial-header accounting.
	h, e := grpcFilterHeaders(header, grpcResponseHeaderPhase, len(":status")+len(strconv.Itoa(statusCode))+32)
	if e != nil {
		return out, e
	}
	initial := h.Values("Grpc-Status")
	validStream := statusCode == 200 && len(h.Values("Content-Type")) == 1 && grpcContentType(h.Get("Content-Type"))
	if !validStream {
		out.Metadata = h
		out.Status = grpcHTTPFallback(statusCode)
		if len(initial) > 0 {
			out.Status, _ = grpcStatus(initial[0])
			if out.Status == 0 {
				return grpcTerminal{}, errGRPCProtocol
			}
		}
		out.Message = h.Get("Grpc-Message")
		out.Metadata.Del("Grpc-Status")
		out.Metadata.Del("Grpc-Message")
		return out, nil
	}
	if bodyBytes < 0 || readErr != nil {
		return out, errGRPCProtocol
	}
	tr, e := grpcFilterHeaders(trailer, grpcResponseTrailerPhase, 0)
	if e != nil {
		return out, e
	}
	final := tr.Values("Grpc-Status")
	if len(initial) > 0 && (bodyBytes > 0 || len(final) > 0) {
		return out, errGRPCProtocol
	}
	selected := tr
	if len(initial) > 0 {
		selected = h
		final = initial
	}
	// A genuinely absent status is UNKNOWN, not an invalid present status.
	// Read/envelope and metadata failures have already been rejected above.
	status := grpcHTTPFallback(statusCode)
	if len(final) != 0 {
		if len(final) != 1 {
			return out, errGRPCProtocol
		}
		status, e = grpcStatus(final[0])
		if e != nil {
			return out, e
		}
	}
	out = grpcTerminal{status, selected.Get("Grpc-Message"), selected.Clone()}
	out.Metadata.Del("Grpc-Status")
	out.Metadata.Del("Grpc-Message")
	return out, nil
}
