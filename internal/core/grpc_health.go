package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

type GRPCHealthResult struct {
	Status string `json:"status"`
}

func grpcHealthResponse(r *http.Response) string {
	const bad = "unavailable"
	if r == nil || r.Body == nil || r.ProtoMajor != 2 || r.StatusCode != 200 || !grpcContentType(r.Header.Get("Content-Type")) ||
		r.Header.Get("Grpc-Encoding") != "" && r.Header.Get("Grpc-Encoding") != "identity" {
		return bad
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 257))
	if err != nil || len(body) > 256 || len(r.Header.Values("Grpc-Status"))+len(r.Trailer.Values("Grpc-Status")) != 1 {
		return bad
	}
	final, err := grpcResponseTerminal(r.StatusCode, r.Header, r.Trailer, int64(len(body)), nil)
	if err != nil {
		return bad
	}
	if final.Status == 12 && len(body) == 0 {
		return "unimplemented"
	}
	if final.Status != 0 || len(body) < 5 || body[0] != 0 || int(binary.BigEndian.Uint32(body[1:5])) != len(body)-5 {
		return bad
	}
	var status uint64
	seen := false
	for p := body[5:]; len(p) != 0; {
		num, typ, n := protowire.ConsumeTag(p)
		if n < 0 {
			return bad
		}
		p = p[n:]
		if num == 1 {
			if seen || typ != protowire.VarintType {
				return bad
			}
			status, n = protowire.ConsumeVarint(p)
			seen = true
		} else {
			n = protowire.ConsumeFieldValue(num, typ, p)
		}
		if n < 0 {
			return bad
		}
		p = p[n:]
	}
	switch status {
	case 1:
		return "serving"
	case 2:
		return "not_serving"
	case 0, 3:
		return "unknown"
	default:
		return bad
	}
}

// ProbeGRPCUpstream issues one standard health RPC on the authenticated
// configuration already running, never a client-supplied endpoint or method.
func (g *Gateway) ProbeGRPCUpstream(ctx context.Context, p Principal, name string, version uint64, services ...string) (GRPCHealthResult, error) {
	var result GRPCHealthResult
	if ctx == nil || !namePattern.MatchString(name) || len(services) > 1 {
		return result, fail("invalid_input")
	}
	service := ""
	if len(services) == 1 {
		service = services[0]
		if !validGRPCServiceName(service) {
			return result, fail("invalid_input")
		}
	}
	selectRoute := func() (*grpcRuntime, error) {
		if e := g.authorizeLocked(p, false); e != nil {
			return nil, e
		}
		if p.Role != "owner" || p.Scoped || g.state.Identity == nil || !g.liveAuthorityLocked(p) || !p.authority.issued {
			return nil, fail("forbidden")
		}
		if g.state.Version != version {
			return nil, fail("config_conflict")
		}
		f := g.forwards[name]
		if f == nil || f.grpc == nil || !f.spec.Enabled || !f.grpc.healthy() {
			return nil, fail("config_conflict")
		}
		return f.grpc, nil
	}
	g.mu.Lock()
	rt, err := selectRoute()
	g.mu.Unlock()
	if err != nil {
		return result, err
	}
	result, err = rt.probeHealth(ctx, service)
	if err != nil {
		return GRPCHealthResult{}, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	current, err := selectRoute()
	if err != nil {
		return GRPCHealthResult{}, err
	}
	if current != rt || ctx.Err() != nil {
		return GRPCHealthResult{}, fail("config_conflict")
	}
	return result, nil
}

func (rt *grpcRuntime) probeHealth(parent context.Context, service string) (GRPCHealthResult, error) {
	bad := GRPCHealthResult{Status: "unavailable"}
	selected := service
	if selected == "" {
		selected = rt.spec.GRPC.PrimaryService
	}
	upstream, ok := rt.upstream(selected)
	if !ok || (service != "" && rt.spec.GRPC.PrimaryService == "") {
		return bad, fail("invalid_input")
	}
	if !rt.healthProbe.CompareAndSwap(false, true) {
		return bad, fail("grpc_health_busy")
	}
	defer rt.healthProbe.Store(false)
	ctx, cancel := context.WithTimeout(parent, min(3*time.Second, time.Duration(rt.spec.GRPC.MaxRPCSeconds)*time.Second))
	defer cancel()
	if ctx.Err() != nil {
		return bad, nil
	}
	call := &grpcCall{ctx: ctx, cancel: cancel}
	if !rt.beginCall(call) {
		return bad, fail("grpc_health_busy")
	}
	defer rt.endCall(call)
	cc, err := upstream.transport.NewClientConn(ctx, "https", upstream.target)
	if err != nil {
		return bad, nil
	}
	defer cc.Close()
	_, port, _ := net.SplitHostPort(upstream.target)
	host := net.JoinHostPort(upstream.serverName, port)
	endpoint := (&url.URL{Scheme: "https", Host: host, Path: "/grpc.health.v1.Health/Check"}).String()
	frame := make([]byte, 5, 5+164)
	if selected != "" {
		frame = protowire.AppendTag(frame, 1, protowire.BytesType)
		frame = protowire.AppendString(frame, selected)
	}
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(frame)-5))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(frame))
	if err != nil {
		return bad, nil
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Grpc-Accept-Encoding", "identity")
	deadline, _ := ctx.Deadline()
	timeout, err := grpcRemainingTimeout(deadline, time.Now())
	if err != nil {
		return bad, nil
	}
	req.Header.Set("Grpc-Timeout", timeout)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return bad, nil
	}
	defer resp.Body.Close()
	return GRPCHealthResult{Status: grpcHealthResponse(resp)}, nil
}
