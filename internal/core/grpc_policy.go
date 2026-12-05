package core

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var grpcServiceName = regexp.MustCompile(`^([A-Za-z_][A-Za-z_0-9]*\.)*[A-Za-z_][A-Za-z_0-9]*$`)

const grpcMaxNamedRoutes = 8
const grpcRoutingPEMBudget = 32 << 10
const grpcPrivateUpstreamVersion = "private-upstream-h2-v1"

type GRPCServiceRoute struct {
	Service    string `json:"service"`
	Target     string `json:"target"`
	ServerName string `json:"serverName"`
	RootPEM    string `json:"rootPEM,omitempty"`
}

func (r *GRPCServiceRoute) UnmarshalJSON(raw []byte) error {
	type plain GRPCServiceRoute
	var next plain
	var fields map[string]json.RawMessage
	bad := func() error { return fail("grpc_policy_invalid") }
	if strictObject(raw, map[string]bool{"service": true, "target": true, "serverName": true, "rootPEM": true}, &next) != nil || json.Unmarshal(raw, &fields) != nil {
		return bad()
	}
	for _, v := range fields {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return bad()
		}
	}
	if !validGRPCServiceName(next.Service) || !grpcPotentialTarget(next.Target) || !validGRPCTLS(next.ServerName, next.RootPEM) {
		return bad()
	}
	*r = GRPCServiceRoute(next)
	return nil
}

func validGRPCServiceName(name string) bool {
	return len(name) <= 160 && grpcServiceName.MatchString(name)
}

type GRPCPolicy struct {
	Version             string             `json:"version"`
	MaxRPCSeconds       int                `json:"maxRPCSeconds"`
	MaxConcurrentRPCs   int                `json:"maxConcurrentRPCs"`
	ServerName          string             `json:"serverName"`
	RootPEM             string             `json:"rootPEM,omitempty"`
	PrimaryService      string             `json:"primaryService,omitempty"`
	FrontendSourceCIDRs []string           `json:"frontendSourceCIDRs,omitempty"`
	UpstreamCIDR        string             `json:"upstreamCIDR,omitempty"`
	ServiceRoutes       []GRPCServiceRoute `json:"serviceRoutes,omitempty"`
}

func (p *GRPCPolicy) UnmarshalJSON(raw []byte) error {
	type plain GRPCPolicy
	var next plain
	var fields map[string]json.RawMessage
	invalid := func() error { return fail("grpc_policy_invalid") }
	if strictObject(raw, map[string]bool{"version": true, "maxRPCSeconds": true, "maxConcurrentRPCs": true, "serverName": true, "rootPEM": true, "primaryService": true, "serviceRoutes": true, "upstreamCIDR": true, "frontendSourceCIDRs": true}, &next) != nil {
		return invalid()
	}
	if json.Unmarshal(raw, &fields) != nil {
		return invalid()
	}
	for _, k := range []string{"version", "maxRPCSeconds", "maxConcurrentRPCs", "serverName"} {
		if _, ok := fields[k]; !ok {
			return invalid()
		}
	}
	for _, v := range fields {
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return invalid()
		}
	}
	_, hasName := fields["primaryService"]
	_, hasRoutes := fields["serviceRoutes"]
	_, hasRange := fields["upstreamCIDR"]
	_, hasIngress := fields["frontendSourceCIDRs"]
	if hasIngress && len(next.FrontendSourceCIDRs) == 0 {
		return invalid()
	}
	if hasName != hasRoutes || hasRoutes && len(next.ServiceRoutes) == 0 || hasRange != (next.Version == grpcPrivateUpstreamVersion) {
		return invalid()
	}
	q := GRPCPolicy(next)
	if validateGRPCPolicy(&q) != nil {
		return invalid()
	}
	*p = q
	return nil
}
func validateGRPCPolicy(p *GRPCPolicy) error {
	bad := func() error { return fail("grpc_policy_invalid") }
	if p == nil || (p.Version != "loopback-h2-v1" && p.Version != grpcPrivateUpstreamVersion) || p.MaxRPCSeconds < 1 || p.MaxRPCSeconds > 300 || p.MaxConcurrentRPCs < 1 || p.MaxConcurrentRPCs > 16 {
		return bad()
	}
	if p.Version == grpcPrivateUpstreamVersion {
		if !grpcPrivatePrefix(p.UpstreamCIDR).IsValid() {
			return bad()
		}
	} else if p.UpstreamCIDR != "" {
		return bad()
	}
	if len(p.FrontendSourceCIDRs) > 8 {
		return bad()
	}
	seenSources := map[string]bool{}
	for _, source := range p.FrontendSourceCIDRs {
		if seenSources[source] || !grpcPrivatePrefix(source).IsValid() {
			return bad()
		}
		seenSources[source] = true
	}
	if !validGRPCTLS(p.ServerName, p.RootPEM) || len(p.ServiceRoutes) > grpcMaxNamedRoutes ||
		(p.PrimaryService != "") != (len(p.ServiceRoutes) > 0) {
		return bad()
	}
	if len(p.ServiceRoutes) == 0 {
		return nil
	}
	if !validGRPCServiceName(p.PrimaryService) {
		return bad()
	}
	services := map[string]bool{p.PrimaryService: true}
	targets := map[string]bool{}
	pemBytes := len(p.RootPEM)
	for _, route := range p.ServiceRoutes {
		pemBytes += len(route.RootPEM)
		if !validGRPCServiceName(route.Service) || services[route.Service] || targets[route.Target] ||
			!grpcTargetInScope(route.Target, p.UpstreamCIDR) || !validGRPCTLS(route.ServerName, route.RootPEM) || pemBytes > grpcRoutingPEMBudget {
			return bad()
		}
		services[route.Service], targets[route.Target] = true, true
	}
	return nil
}
func validGRPCTLS(name, rootPEM string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	if len(rootPEM) > 16384 {
		return false
	}
	rest := []byte(rootPEM)
	count := 0
	for len(rest) > 0 {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		// pem.Decode searches ahead on malformed input. Bound it to the first block.
		end := bytes.Index(rest, []byte("-----END CERTIFICATE-----"))
		if end < 0 {
			return false
		}
		end += len("-----END CERTIFICATE-----")
		if bytes.Count(rest[:end], []byte("-----BEGIN")) != 1 {
			return false
		}
		block, tail := pem.Decode(rest[:end])
		if block == nil || len(tail) != 0 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return false
		}
		if _, e := x509.ParseCertificate(block.Bytes); e != nil {
			return false
		}
		count++
		if count > 8 {
			return false
		}
		rest = rest[end:]
	}
	if rootPEM != "" && count == 0 {
		return false
	}
	return true
}

var grpcSpecFields = map[string]bool{"name": true, "kind": true, "listen": true, "target": true, "enabled": true, "grpc": true, "frontendProtocol": true, "httpHost": true}

func validateGRPCSpec(s Spec) error {
	bad := func() error { return fail("grpc_policy_invalid") }
	if s.Kind != "grpc" || !namePattern.MatchString(s.Name) || validateGRPCPolicy(s.GRPC) != nil {
		return bad()
	}
	v := reflect.ValueOf(s)
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		key := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if !grpcSpecFields[key] && !v.Field(i).IsZero() {
			return bad()
		}
	}
	localListen := validGRPCLoopback(s.Listen)
	if len(s.GRPC.FrontendSourceCIDRs) > 0 {
		ip, _, valid := literalEndpoint(s.Listen)
		if !valid || !privateIPv4(ip) || !isGRPCFrontendTLS(s) {
			return bad()
		}
	} else if !localListen {
		return bad()
	}
	if !grpcTargetInScope(s.Target, s.GRPC.UpstreamCIDR) || s.Listen == s.Target {
		return bad()
	}
	private := !validGRPCLoopback(s.Target)
	for _, route := range s.GRPC.ServiceRoutes {
		if route.Target == s.Listen || route.Target == s.Target {
			return bad()
		}
		private = private || !validGRPCLoopback(route.Target)
	}
	if private != (s.GRPC.Version == grpcPrivateUpstreamVersion) {
		return bad()
	}
	if s.FrontendProtocol == "" {
		if s.HTTPHost != "" {
			return bad()
		}
	} else if !isGRPCFrontendTLS(s) || grpcFrontendHost(s) == "" {
		return bad()
	}
	return nil
}
func grpcPrivateScope(s Spec) bool {
	return s.Kind == "grpc" && s.GRPC != nil && (s.GRPC.Version == grpcPrivateUpstreamVersion || len(s.GRPC.FrontendSourceCIDRs) > 0)
}

func grpcPrivatePrefix(raw string) netip.Prefix {
	p, ok := PrivateNetworkPrefix(raw)
	if !ok || p.Bits() < 24 {
		return netip.Prefix{}
	}
	return p
}

func grpcPotentialTarget(raw string) bool {
	a, _, ok := literalEndpoint(raw)
	return ok && (privateIPv4(a) || a.String() == "127.0.0.1")
}

func grpcTargetInScope(raw, scope string) bool {
	if validGRPCLoopback(raw) {
		return true
	}
	a, _, ok := literalEndpoint(raw)
	return ok && privateIPv4(a) && grpcPrivatePrefix(scope).Contains(a)
}

func validGRPCLoopback(address string) bool {
	host, port, err := net.SplitHostPort(address)
	n, e := strconv.Atoi(port)
	return err == nil && e == nil && host == "127.0.0.1" && n >= 1024 && n <= 65535 && strconv.Itoa(n) == port
}
func (s *Spec) validateGRPCJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return fail("grpc_policy_invalid")
	}
	return s.validateGRPCJSONFields(raw, fields)
}

func (s *Spec) validateGRPCJSONFields(raw []byte, fields map[string]json.RawMessage) error {
	for k := range fields {
		if strings.EqualFold(k, "grpc") && k != "grpc" {
			return fail("grpc_policy_invalid")
		}
	}
	var kind string
	_ = json.Unmarshal(fields["kind"], &kind)
	if kind != "grpc" {
		if _, ok := fields["grpc"]; ok {
			return fail("grpc_policy_invalid")
		}
		return nil
	}
	for k, value := range fields {
		if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("grpc_policy_invalid")
		}
		if !grpcSpecFields[k] {
			return fail("grpc_policy_invalid")
		}
	}
	type plain Spec
	var next plain
	if strictObject(raw, grpcSpecFields, &next) != nil || validateGRPCSpec(Spec(next)) != nil {
		return fail("grpc_policy_invalid")
	}
	return nil
}
func copyGRPCPolicy(p *GRPCPolicy) *GRPCPolicy {
	if p == nil {
		return nil
	}
	q := *p
	q.ServiceRoutes = slices.Clone(p.ServiceRoutes)
	q.FrontendSourceCIDRs = slices.Clone(p.FrontendSourceCIDRs)
	return &q
}
