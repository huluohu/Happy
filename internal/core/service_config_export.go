package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

const serviceConfigExportBytes = 8 << 20

type ServiceConfigExportRequest struct {
	Version uint64   `json:"version"`
	Names   []string `json:"names"`
}

// The route shares this exact decoder with direct Go JSON consumers: ordinary
// encoding/json struct matching alone accepts duplicate and case-aliased keys.
func (r *ServiceConfigExportRequest) UnmarshalJSON(raw []byte) error {
	type plain ServiceConfigExportRequest
	var v plain
	if err := strictObject(raw, map[string]bool{"version": true, "names": true}, &v); err != nil {
		return fail("invalid_input")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return fail("invalid_input")
	}
	for _, key := range []string{"version", "names"} {
		value, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fail("invalid_input")
		}
	}
	req := ServiceConfigExportRequest(v)
	if err := validateServiceExportRequest(req); err != nil {
		return err
	}
	*r = req
	return nil
}

func validateServiceExportRequest(req ServiceConfigExportRequest) error {
	if req.Version > 9007199254740991 || len(req.Names) < 1 || len(req.Names) > 128 {
		return fail("invalid_input")
	}
	seen := make(map[string]bool, len(req.Names))
	for _, name := range req.Names {
		if !namePattern.MatchString(name) || seen[name] {
			return fail("invalid_input")
		}
		seen[name] = true
	}
	return nil
}

type ServiceConfigExport struct {
	Filename    string
	ContentType string
	Body        []byte
}

// Frozen public inspection DTOs. Never embed Spec or production policy types:
// newly added fields require deliberate classification and approval.
type serviceExportSpec struct {
	HTTPText            *serviceExportText      `json:"httpText,omitempty"`
	HTTPTransfer        *serviceExportTransfer  `json:"httpTransfer,omitempty"`
	HTTPAuth            *serviceExportAuth      `json:"httpAuth,omitempty"`
	StaticPolicy        *serviceExportStatic    `json:"staticPolicy,omitempty"`
	BackendPool         *serviceExportPool      `json:"backendPool,omitempty"`
	BackendDNS          *serviceExportDNS       `json:"backendDNS,omitempty"`
	HTTPPlaintext       *serviceExportPlaintext `json:"httpPlaintext,omitempty"`
	FrontendProtocol    string                  `json:"frontendProtocol,omitempty"`
	HTTPCORS            *serviceExportCORS      `json:"httpCORS,omitempty"`
	HTTPResponseHeaders []serviceExportHeader   `json:"httpResponseHeaders,omitempty"`
	HTTPAction          string                  `json:"httpAction,omitempty"`
	HTTPRedirectURL     string                  `json:"httpRedirectURL,omitempty"`
	HTTPRedirectStatus  int                     `json:"httpRedirectStatus,omitempty"`
	HTTPRedirectQuery   string                  `json:"httpRedirectQuery,omitempty"`
	HTTPHost            string                  `json:"httpHost,omitempty"`
	HTTPPreserveHost    bool                    `json:"httpPreserveHost,omitempty"`
	HTTPForwardHeaders  string                  `json:"httpForwardHeaders,omitempty"`
	HTTPPathPrefix      string                  `json:"httpPathPrefix,omitempty"`
	HTTPStripPrefix     bool                    `json:"httpStripPrefix,omitempty"`
	Network             *serviceExportNetwork   `json:"network,omitempty"`
	TCPMaxConnections   int                     `json:"tcpMaxConnections,omitempty"`
	TCPIdleSeconds      int                     `json:"tcpIdleSeconds,omitempty"`
	UDPIdleSeconds      int                     `json:"udpIdleSeconds,omitempty"`
	UDPMaxSessions      int                     `json:"udpMaxSessions,omitempty"`
	Site                string                  `json:"site,omitempty"`
	SiteDigest          string                  `json:"siteDigest,omitempty"`
	WebSocket           bool                    `json:"webSocket,omitempty"`
	WebSocketMaxSeconds int                     `json:"webSocketMaxSeconds,omitempty"`
	UpstreamScheme      string                  `json:"upstreamScheme,omitempty"`
	TLSRootPEM          string                  `json:"tlsRootPEM,omitempty"`
	TLSServerName       string                  `json:"tlsServerName,omitempty"`
	Kind                string                  `json:"kind,omitempty"`
	Name                string                  `json:"name"`
	Listen              string                  `json:"listen"`
	Target              string                  `json:"target"`
	Enabled             bool                    `json:"enabled"`
}

type serviceExportNetwork struct {
	Mode           string   `json:"mode"`
	SourceCIDRs    []string `json:"sourceCIDRs"`
	TargetIPv6CIDR string   `json:"targetIPv6CIDR,omitempty"`
	TargetCIDR     string   `json:"targetCIDR"`
	HTTPAuthority  string   `json:"httpAuthority,omitempty"`
}

type serviceExportAuth struct {
	Version       string   `json:"version"`
	Mode          string   `json:"mode"`
	ExcludedPaths []string `json:"excludedPaths,omitempty"`
}

type serviceExportStatic struct {
	Version          string   `json:"version"`
	IndexFiles       []string `json:"indexFiles,omitempty"`
	NotFoundFile     string   `json:"notFoundFile,omitempty"`
	SPAFallback      string   `json:"spaFallback,omitempty"`
	DirectoryListing bool     `json:"directoryListing,omitempty"`
	CacheMode        string   `json:"cacheMode"`
}

type serviceExportDNS struct {
	Family     string   `json:"family,omitempty"`
	PreferIPv6 bool     `json:"preferIPv6,omitempty"`
	Resolver   string   `json:"resolver"`
	Addresses  []string `json:"addresses"`
	CNAMEChain []string `json:"cnameChain,omitempty"`
}

type serviceExportPool struct {
	Mode            string                `json:"mode"`
	HealthPath      string                `json:"healthPath"`
	IntervalSeconds int                   `json:"intervalSeconds"`
	TimeoutMillis   int                   `json:"timeoutMillis"`
	Targets         []serviceExportTarget `json:"targets"`
}

type serviceExportTarget struct {
	Target        string            `json:"target"`
	BackendDNS    *serviceExportDNS `json:"backendDNS,omitempty"`
	TLSServerName string            `json:"tlsServerName,omitempty"`
}

type serviceExportPlaintext struct {
	Mode  string `json:"mode"`
	Query string `json:"query"`
}

type serviceExportCORS struct {
	Origins        []string `json:"origins"`
	Methods        []string `json:"methods"`
	RequestHeaders []string `json:"requestHeaders,omitempty"`
	ExposeHeaders  []string `json:"exposeHeaders,omitempty"`
}

type serviceExportHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type serviceExportText struct {
	Version string `json:"version"`
	Status  int    `json:"status"`
	Body    string `json:"body"`
}

type serviceExportTransfer struct {
	Version               string `json:"version"`
	TotalSeconds          int    `json:"totalSeconds"`
	UploadSeconds         int    `json:"uploadSeconds"`
	ResponseHeaderSeconds int    `json:"responseHeaderSeconds"`
}

func serviceExportSlice[T any](v []T) []T {
	if v == nil {
		return nil
	}
	return append(make([]T, 0, len(v)), v...)
}
func projectSpecForExport(s *Spec) *serviceExportSpec {
	if s == nil {
		return nil
	}
	v := &serviceExportSpec{
		HTTPText:            projectHTTPTextResponseForExport(s.HTTPText),
		HTTPTransfer:        projectHTTPTransferPolicyForExport(s.HTTPTransfer),
		HTTPAuth:            projectBusinessAuthPolicyForExport(s.HTTPAuth),
		StaticPolicy:        projectStaticSitePolicyForExport(s.StaticPolicy),
		BackendPool:         projectBackendPoolPolicyForExport(s.BackendPool),
		BackendDNS:          projectBackendDNSPolicyForExport(s.BackendDNS),
		HTTPPlaintext:       projectHTTPPlaintextPolicyForExport(s.HTTPPlaintext),
		FrontendProtocol:    s.FrontendProtocol,
		HTTPCORS:            projectHTTPCORSPolicyForExport(s.HTTPCORS),
		HTTPResponseHeaders: nil,
		HTTPAction:          s.HTTPAction,
		HTTPRedirectURL:     s.HTTPRedirectURL,
		HTTPRedirectStatus:  s.HTTPRedirectStatus,
		HTTPRedirectQuery:   s.HTTPRedirectQuery,
		HTTPHost:            s.HTTPHost,
		HTTPPreserveHost:    s.HTTPPreserveHost,
		HTTPForwardHeaders:  s.HTTPForwardHeaders,
		HTTPPathPrefix:      s.HTTPPathPrefix,
		HTTPStripPrefix:     s.HTTPStripPrefix,
		Network:             projectNetworkPolicyForExport(s.Network),
		TCPMaxConnections:   s.TCPMaxConnections,
		TCPIdleSeconds:      s.TCPIdleSeconds,
		UDPIdleSeconds:      s.UDPIdleSeconds,
		UDPMaxSessions:      s.UDPMaxSessions,
		Site:                s.Site,
		SiteDigest:          s.SiteDigest,
		WebSocket:           s.WebSocket,
		WebSocketMaxSeconds: s.WebSocketMaxSeconds,
		UpstreamScheme:      s.UpstreamScheme,
		TLSRootPEM:          s.TLSRootPEM,
		TLSServerName:       s.TLSServerName,
		Kind:                s.Kind,
		Name:                s.Name,
		Listen:              s.Listen,
		Target:              s.Target,
		Enabled:             s.Enabled,
	}
	if s.HTTPResponseHeaders != nil {
		v.HTTPResponseHeaders = make([]serviceExportHeader, len(s.HTTPResponseHeaders))
		for i := range s.HTTPResponseHeaders {
			v.HTTPResponseHeaders[i] = *projectHTTPResponseHeaderForExport(&s.HTTPResponseHeaders[i])
		}
	}
	return v
}

func projectNetworkPolicyForExport(s *NetworkPolicy) *serviceExportNetwork {
	if s == nil {
		return nil
	}
	v := &serviceExportNetwork{
		Mode:           s.Mode,
		SourceCIDRs:    serviceExportSlice(s.SourceCIDRs),
		TargetIPv6CIDR: s.TargetIPv6CIDR,
		TargetCIDR:     s.TargetCIDR,
		HTTPAuthority:  s.HTTPAuthority,
	}
	return v
}

func projectBusinessAuthPolicyForExport(s *BusinessAuthPolicy) *serviceExportAuth {
	if s == nil {
		return nil
	}
	v := &serviceExportAuth{
		Version:       s.Version,
		Mode:          s.Mode,
		ExcludedPaths: serviceExportSlice(s.ExcludedPaths),
	}
	return v
}

func projectStaticSitePolicyForExport(s *StaticSitePolicy) *serviceExportStatic {
	if s == nil {
		return nil
	}
	v := &serviceExportStatic{
		Version:          s.Version,
		IndexFiles:       serviceExportSlice(s.IndexFiles),
		NotFoundFile:     s.NotFoundFile,
		SPAFallback:      s.SPAFallback,
		DirectoryListing: s.DirectoryListing,
		CacheMode:        s.CacheMode,
	}
	return v
}

func projectBackendDNSPolicyForExport(s *BackendDNSPolicy) *serviceExportDNS {
	if s == nil {
		return nil
	}
	v := &serviceExportDNS{
		Family:     s.Family,
		PreferIPv6: s.PreferIPv6,
		Resolver:   s.Resolver,
		Addresses:  serviceExportSlice(s.Addresses),
		CNAMEChain: serviceExportSlice(s.CNAMEChain),
	}
	return v
}

func projectBackendPoolPolicyForExport(s *BackendPoolPolicy) *serviceExportPool {
	if s == nil {
		return nil
	}
	v := &serviceExportPool{
		Mode:            s.Mode,
		HealthPath:      s.HealthPath,
		IntervalSeconds: s.IntervalSeconds,
		TimeoutMillis:   s.TimeoutMillis,
		Targets:         nil,
	}
	if s.Targets != nil {
		v.Targets = make([]serviceExportTarget, len(s.Targets))
		for i := range s.Targets {
			v.Targets[i] = *projectBackendTargetForExport(&s.Targets[i])
		}
	}
	return v
}

func projectBackendTargetForExport(s *BackendTarget) *serviceExportTarget {
	if s == nil {
		return nil
	}
	v := &serviceExportTarget{
		Target:        s.Target,
		BackendDNS:    projectBackendDNSPolicyForExport(s.BackendDNS),
		TLSServerName: s.TLSServerName,
	}
	return v
}

func projectHTTPPlaintextPolicyForExport(s *HTTPPlaintextPolicy) *serviceExportPlaintext {
	if s == nil {
		return nil
	}
	v := &serviceExportPlaintext{
		Mode:  s.Mode,
		Query: s.Query,
	}
	return v
}

func projectHTTPCORSPolicyForExport(s *HTTPCORSPolicy) *serviceExportCORS {
	if s == nil {
		return nil
	}
	v := &serviceExportCORS{
		Origins:        serviceExportSlice(s.Origins),
		Methods:        serviceExportSlice(s.Methods),
		RequestHeaders: serviceExportSlice(s.RequestHeaders),
		ExposeHeaders:  serviceExportSlice(s.ExposeHeaders),
	}
	return v
}

func projectHTTPResponseHeaderForExport(s *HTTPResponseHeader) *serviceExportHeader {
	if s == nil {
		return nil
	}
	v := &serviceExportHeader{
		Name:  s.Name,
		Value: s.Value,
	}
	return v
}

func projectHTTPTextResponseForExport(s *HTTPTextResponse) *serviceExportText {
	if s == nil {
		return nil
	}
	v := &serviceExportText{
		Version: s.Version,
		Status:  s.Status,
		Body:    s.Body,
	}
	return v
}

func projectHTTPTransferPolicyForExport(s *HTTPTransferPolicy) *serviceExportTransfer {
	if s == nil {
		return nil
	}
	v := &serviceExportTransfer{
		Version:               s.Version,
		TotalSeconds:          s.TotalSeconds,
		UploadSeconds:         s.UploadSeconds,
		ResponseHeaderSeconds: s.ResponseHeaderSeconds,
	}
	return v
}

type serviceExportSnapshot struct {
	At              time.Time
	Version         uint64
	Names           []string
	Services        []serviceExportSpec
	IdentityVersion uint64
}

// ExportServiceConfiguration is read-only. It never clones State/diskState,
// touches custody/dependency contents, or holds g.mu while rendering or writing.
func (g *Gateway) ExportServiceConfiguration(ctx context.Context, p Principal, req ServiceConfigExportRequest) (ServiceConfigExport, error) {
	if err := ctx.Err(); err != nil {
		return ServiceConfigExport{}, err
	}
	if err := authorize(p, false); err != nil {
		return ServiceConfigExport{}, err
	}
	if err := validateServiceExportRequest(req); err != nil {
		return ServiceConfigExport{}, err
	}
	// Lazy construction supports existing in-process manually constructed gateways;
	// production Open also initializes this independent two-slot budget.
	g.mu.Lock()
	if g.serviceConfigExportBudget == nil {
		g.serviceConfigExportBudget = make(chan struct{}, 2)
	}
	budget := g.serviceConfigExportBudget
	g.mu.Unlock()
	select {
	case budget <- struct{}{}:
		defer func() { <-budget }()
	default:
		return ServiceConfigExport{}, fail("service_export_busy")
	}
	snap, err := g.serviceConfigExportSnapshot(ctx, p, req)
	if err != nil {
		return ServiceConfigExport{}, err
	}
	out, err := renderServiceConfigExport(ctx, snap, serviceConfigExportBytes)
	if err != nil {
		return ServiceConfigExport{}, err
	}
	if err = g.revalidateServiceConfigExport(ctx, p, snap); err != nil {
		return ServiceConfigExport{}, err
	}
	return out, nil
}

func serviceExportIdentityVersion(g *Gateway) uint64 {
	if g.state.Identity == nil {
		return 0
	}
	return g.state.Identity.Version()
}

// Waiting for g.mu itself is not interruptible. The snapshot and explicit deep
// projection are atomic; context is checked again immediately after admission.
func (g *Gateway) serviceConfigExportSnapshot(ctx context.Context, p Principal, req ServiceConfigExportRequest) (serviceExportSnapshot, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return serviceExportSnapshot{}, err
	}
	if err := g.authorizeLocked(p, false); err != nil {
		return serviceExportSnapshot{}, err
	}
	if req.Version != g.state.Version {
		return serviceExportSnapshot{}, fail("config_conflict")
	}
	snap := serviceExportSnapshot{At: g.now().UTC(), Version: req.Version, Names: serviceExportSlice(req.Names), IdentityVersion: serviceExportIdentityVersion(g)}
	sort.Strings(snap.Names)
	selected := make([]*Spec, 0, len(snap.Names))
	for _, name := range snap.Names {
		if !auditAccess(p, name) {
			return serviceExportSnapshot{}, fail("forbidden")
		}
		var found *Spec
		for i := range g.state.Services {
			if g.state.Services[i].Name == name {
				found = &g.state.Services[i]
				break
			}
		}
		if found == nil {
			return serviceExportSnapshot{}, fail("forbidden")
		}
		selected = append(selected, found)
	}
	for _, spec := range selected {
		if err := ctx.Err(); err != nil {
			return serviceExportSnapshot{}, err
		}
		switch spec.Kind {
		case "", "tcp", "udp", "http", "static":
		default:
			return serviceExportSnapshot{}, fail("service_export_unsupported_kind")
		}
		snap.Services = append(snap.Services, *projectSpecForExport(spec))
	}
	return snap, nil
}

func (g *Gateway) revalidateServiceConfigExport(ctx context.Context, p Principal, snap serviceExportSnapshot) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := g.authorizeLocked(p, false); err != nil {
		return err
	}
	if serviceExportIdentityVersion(g) != snap.IdentityVersion {
		return fail("identity_conflict")
	}
	if g.state.Version != snap.Version {
		return fail("config_conflict")
	}
	for _, name := range snap.Names {
		if !auditAccess(p, name) {
			return fail("forbidden")
		}
		found := false
		for i := range g.state.Services {
			if g.state.Services[i].Name == name {
				found = true
				break
			}
		}
		if !found {
			return fail("forbidden")
		}
	}
	return ctx.Err()
}

type serviceExportBuffer struct {
	buffer bytes.Buffer
	ctx    context.Context
	max    int
}

func (b *serviceExportBuffer) Write(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	if len(p) > b.max-b.buffer.Len() {
		return 0, fail("service_export_limit")
	}
	return b.buffer.Write(p)
}

// Encode one service at a time, never the entire document. encoding/json has a
// per-value temporary allocation; existing persisted field/state limits bound
// each service, not the output cap. Each actual writer call checks context.
func renderServiceConfigExport(ctx context.Context, snap serviceExportSnapshot, maxBytes int) (ServiceConfigExport, error) {
	b := serviceExportBuffer{ctx: ctx, max: maxBytes}
	header, err := json.Marshal(struct {
		Format               string   `json:"format"`
		FormatVersion        int      `json:"formatVersion"`
		GeneratedAt          string   `json:"generatedAt"`
		Version              uint64   `json:"version"`
		Names                []string `json:"names"`
		Purpose              string   `json:"purpose"`
		Restorable           bool     `json:"restorable"`
		DependenciesIncluded bool     `json:"dependenciesIncluded"`
	}{"happy-authorized-service-config", 1, snap.At.UTC().Format(time.RFC3339), snap.Version, snap.Names, "review-and-migration-preparation", false, false})
	if err != nil {
		return ServiceConfigExport{}, err
	}
	if _, err = b.Write(header[:len(header)-1]); err != nil {
		return ServiceConfigExport{}, err
	}
	if _, err = b.Write([]byte(",\"services\":[")); err != nil {
		return ServiceConfigExport{}, err
	}
	enc := json.NewEncoder(&b)
	for i := range snap.Services {
		if err = ctx.Err(); err != nil {
			return ServiceConfigExport{}, err
		}
		if i > 0 {
			if _, err = b.Write([]byte(",")); err != nil {
				return ServiceConfigExport{}, err
			}
		}
		if err = enc.Encode(snap.Services[i]); err != nil {
			return ServiceConfigExport{}, err
		}
	}
	if _, err = b.Write([]byte("]}\n")); err != nil {
		return ServiceConfigExport{}, err
	}
	return ServiceConfigExport{Filename: fmt.Sprintf("happy-services-v%d.json", snap.Version), ContentType: "application/json; charset=utf-8", Body: b.buffer.Bytes()}, nil
}
