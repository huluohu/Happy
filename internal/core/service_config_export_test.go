package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestServiceConfigExportProjectionContract(t *testing.T) {
	g := openTest(t)
	g.state.Version = 7
	g.now = func() time.Time { return time.Date(2026, 11, 16, 1, 2, 3, 0, time.FixedZone("offset", 3600)) }
	g.state.Services = []Spec{{Name: "beta", Listen: "127.0.0.1:18880", Target: "127.0.0.1:19880"}, {Name: "alpha", Listen: "127.0.0.1:18881", HTTPText: &HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "中\x00<script>\u2028"}, CertificatePEM: "PRIVATE_CERT_SENTINEL", WOL: &WOLConfig{}}}
	names := []string{"beta", "alpha"}
	out, err := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Version: 7, Names: names})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err = json.Unmarshal(out.Body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["format"] != "happy-authorized-service-config" || doc["version"] != float64(7) || doc["restorable"] != false || doc["dependenciesIncluded"] != false || !reflect.DeepEqual(doc["names"], []any{"alpha", "beta"}) {
		t.Fatal(doc)
	}
	if len(doc) != 9 || doc["formatVersion"] != float64(1) || doc["generatedAt"] != "2026-11-16T00:02:03Z" || doc["purpose"] != "review-and-migration-preparation" || out.Filename != "happy-services-v7.json" || out.ContentType != "application/json; charset=utf-8" {
		t.Fatal("envelope metadata", doc, out.Filename, out.ContentType)
	}
	services := doc["services"].([]any)
	if len(services) != 2 || services[0].(map[string]any)["name"] != "alpha" || services[1].(map[string]any)["name"] != "beta" || services[0].(map[string]any)["httpText"].(map[string]any)["body"] != "中\x00<script>\u2028" || strings.Contains(string(out.Body), "PRIVATE_CERT_SENTINEL") {
		t.Fatal("complete sorted exact JSON data", doc)
	}
	if !reflect.DeepEqual(names, []string{"beta", "alpha"}) {
		t.Fatal("mutated caller names")
	}
}

// Pin the complete source field inventory. These literals, not the source type,
// decide what a future policy field does in the export contract.
func TestServiceConfigExportFieldClassification(t *testing.T) {
	cases := []struct {
		source, export any
		fields         string
		excluded       string
	}{
		{Spec{}, serviceExportSpec{}, "HTTPText HTTPTransfer HTTPAuth StaticPolicy BackendPool BackendDNS HTTPPlaintext FrontendProtocol HTTPCORS HTTPResponseHeaders HTTPAction HTTPRedirectURL HTTPRedirectStatus HTTPRedirectQuery HTTPHost HTTPPreserveHost HTTPForwardHeaders HTTPPathPrefix HTTPStripPrefix Network TCPMaxConnections TCPIdleSeconds UDPIdleSeconds UDPMaxSessions Site SiteDigest WebSocket WebSocketMaxSeconds UpstreamScheme TLSRootPEM TLSServerName Kind Name Listen Target Enabled", "CloudflareDNS WebDAV GRPC WOL STUN DDNS CertificateSHA256 CertificatePEM IPDBPriority Database"},
		{NetworkPolicy{}, serviceExportNetwork{}, "Mode SourceCIDRs TargetIPv6CIDR TargetCIDR HTTPAuthority", ""},
		{BusinessAuthPolicy{}, serviceExportAuth{}, "Version Mode ExcludedPaths", ""},
		{StaticSitePolicy{}, serviceExportStatic{}, "Version IndexFiles NotFoundFile SPAFallback DirectoryListing CacheMode", ""},
		{BackendDNSPolicy{}, serviceExportDNS{}, "Family PreferIPv6 Resolver Addresses CNAMEChain", ""},
		{BackendPoolPolicy{}, serviceExportPool{}, "Mode HealthPath IntervalSeconds TimeoutMillis Targets", ""},
		{BackendTarget{}, serviceExportTarget{}, "Target BackendDNS TLSServerName", ""},
		{HTTPPlaintextPolicy{}, serviceExportPlaintext{}, "Mode Query", ""},
		{HTTPCORSPolicy{}, serviceExportCORS{}, "Origins Methods RequestHeaders ExposeHeaders", ""},
		{HTTPResponseHeader{}, serviceExportHeader{}, "Name Value", ""},
		{HTTPTextResponse{}, serviceExportText{}, "Version Status Body", ""},
		{HTTPTransferPolicy{}, serviceExportTransfer{}, "Version TotalSeconds UploadSeconds ResponseHeaderSeconds", ""},
	}
	for _, tc := range cases {
		source, dto := reflect.TypeOf(tc.source), reflect.TypeOf(tc.export)
		allowed, excluded := strings.Fields(tc.fields), strings.Fields(tc.excluded)
		got := []string{}
		for i := 0; i < source.NumField(); i++ {
			got = append(got, source.Field(i).Name)
		}
		want := append(append([]string{}, allowed...), excluded...)
		sort.Strings(want)
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s unclassified fields: got %v want %v", source, got, want)
		}
		if dto.NumField() != len(allowed) {
			t.Fatal("DTO inventory changed", dto)
		}
		for _, name := range allowed {
			sf, _ := source.FieldByName(name)
			df, ok := dto.FieldByName(name)
			if !ok || sf.Tag != df.Tag {
				t.Fatal("field/tags differ", source, name)
			}
			if sf.Type.Kind() == reflect.Pointer && sf.Type == df.Type {
				t.Fatal("live nested policy in DTO", name)
			}
		}
	}
}

func serviceExportPopulated(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		serviceExportPopulated(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Field(i).CanSet() {
				serviceExportPopulated(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := 0; i < v.Len(); i++ {
			serviceExportPopulated(v.Index(i))
		}
	case reflect.String:
		v.SetString("exact 中\x00\n\"<script>\u2028")
	case reflect.Int:
		v.SetInt(17)
	case reflect.Bool:
		v.SetBool(true)
	}
}
func TestServiceConfigExportExactAllowlistAndDeepCopy(t *testing.T) {
	s := Spec{}
	serviceExportPopulated(reflect.ValueOf(&s).Elem())
	// These excluded source pointers are populated too: never serialized/read by projection.
	dto := projectSpecForExport(&s)
	raw, _ := json.Marshal(s)
	var want map[string]any
	_ = json.Unmarshal(raw, &want)
	for _, key := range []string{"cloudflareDNS", "webdav", "grpc", "wol", "stun", "ddns", "certificateSHA256", "certificatePEM", "ipdbPriority", "database"} {
		delete(want, key)
	}
	raw, _ = json.Marshal(dto)
	var got map[string]any
	_ = json.Unmarshal(raw, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("allowlist projection changed exact public values:\ngot %s\nwant %v", raw, want)
	}
	frozen := string(raw)
	s.Network.SourceCIDRs[0] = "changed"
	s.HTTPAuth.ExcludedPaths[0] = "changed"
	s.StaticPolicy.IndexFiles[0] = "changed"
	s.BackendDNS.Addresses[0] = "changed"
	s.BackendDNS.CNAMEChain[0] = "changed"
	s.BackendPool.Targets[0].Target = "changed"
	s.BackendPool.Targets[0].BackendDNS.Addresses[0] = "changed"
	s.HTTPCORS.Origins[0] = "changed"
	s.HTTPCORS.Methods[0] = "changed"
	s.HTTPCORS.RequestHeaders[0] = "changed"
	s.HTTPCORS.ExposeHeaders[0] = "changed"
	s.HTTPResponseHeaders[0].Value = "changed"
	s.HTTPText.Body = "changed"
	s.HTTPTransfer.TotalSeconds = 42
	s.HTTPPlaintext.Mode = "changed"
	raw, _ = json.Marshal(dto)
	if string(raw) != frozen {
		t.Fatal("projection aliases source")
	}
	for _, s := range []Spec{{Name: "zero"}, {BackendDNS: &BackendDNSPolicy{}}, {BackendDNS: &BackendDNSPolicy{Addresses: []string{}}}, {BackendPool: &BackendPoolPolicy{Targets: []BackendTarget{}}}} {
		a, _ := json.Marshal(s)
		b, _ := json.Marshal(projectSpecForExport(&s))
		if string(a) != string(b) {
			var x, y any
			json.Unmarshal(a, &x)
			json.Unmarshal(b, &y)
			if !reflect.DeepEqual(x, y) {
				t.Fatal("nil/empty/omitempty semantics", string(a), string(b))
			}
		}
	}
}

func TestServiceConfigExportValidationAndReadAccess(t *testing.T) {
	g := openTest(t)
	g.state.Version = 7
	g.state.Services = []Spec{{Name: "alpha"}, {Name: "Alpha"}, {Name: "typed", Kind: "ddns"}}
	tests := []struct {
		req  ServiceConfigExportRequest
		p    Principal
		want string
	}{
		{ServiceConfigExportRequest{Version: 7}, owner, "invalid_input"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{"alpha", "alpha"}}, owner, "invalid_input"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{" alpha"}}, owner, "invalid_input"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{""}}, owner, "invalid_input"},
		{ServiceConfigExportRequest{Version: 9007199254740992, Names: []string{"alpha"}}, owner, "invalid_input"},
		{ServiceConfigExportRequest{Version: 6, Names: []string{"alpha"}}, owner, "config_conflict"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{"missing"}}, owner, "forbidden"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{"alpha", "typed"}}, owner, "service_export_unsupported_kind"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{"alpha"}}, Principal{}, "unauthorized"},
		{ServiceConfigExportRequest{Version: 7, Names: []string{"Alpha"}}, Principal{Actor: "v", Session: "v", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}, "forbidden"},
	}
	names := []string{}
	for i := 0; i < 129; i++ {
		names = append(names, fmt.Sprintf("s-%03d", i))
	}
	tests = append(tests, struct {
		req  ServiceConfigExportRequest
		p    Principal
		want string
	}{ServiceConfigExportRequest{Version: 7, Names: names}, owner, "invalid_input"})
	for _, tc := range tests {
		out, e := g.ExportServiceConfiguration(context.Background(), tc.p, tc.req)
		if e == nil || e.Error() != tc.want || len(out.Body) != 0 {
			t.Errorf("%+v: got %v len=%d want %s", tc.req, e, len(out.Body), tc.want)
		}
	}
	for _, p := range []Principal{owner, {Actor: "v", Session: "v", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}, {Actor: "s", Session: "s", Role: "owner", Scoped: true, ServiceNames: map[string]bool{"alpha": true}}} {
		if _, e := g.ExportServiceConfiguration(context.Background(), p, ServiceConfigExportRequest{Version: 7, Names: []string{"alpha"}}); e != nil {
			t.Fatal("valid read denied", e)
		}
	}
	if _, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Version: 7, Names: []string{"alpha", "Alpha"}}); e != nil {
		t.Fatal("service names are exact, not case-folded", e)
	}
	g.state.Services = nil
	names = nil
	for i := 0; i < 128; i++ {
		n := fmt.Sprintf("s-%03d", i)
		g.state.Services = append(g.state.Services, Spec{Name: n, Kind: []string{"", "tcp", "udp", "http", "static"}[i%5]})
		names = append(names, n)
	}
	if _, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Version: 7, Names: names}); e != nil {
		t.Fatal("128 permitted names rejected", e)
	}
	g.closed = true
	_, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Version: 7, Names: []string{names[0]}})
	code(t, e, "closed")
	g.closed = false
}

func TestServiceConfigExportStrictRequestJSON(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `[]`, `{"version":0}`, `{"names":["alpha"]}`, `{"version":null,"names":["alpha"]}`, `{"version":0,"names":null}`, `{"version":0,"names":[null]}`, `{"version":0,"Version":0,"names":["alpha"]}`, `{"version":0,"version":0,"names":["alpha"]}`, `{"version":0,"names":["alpha"],"Names":["alpha"]}`, `{"version":0,"names":["alpha"],"unknown":1}`, `{"version":-1,"names":["alpha"]}`, `{"version":1.0,"names":["alpha"]}`, `{"version":0,"names":[1]}`} {
		var req ServiceConfigExportRequest
		if e := json.Unmarshal([]byte(raw), &req); e == nil {
			t.Error("accepted invalid JSON", raw)
		}
	}
}

func TestServiceConfigExportBoundsAndWriterCancellation(t *testing.T) {
	snap := serviceExportSnapshot{At: time.Unix(0, 0), Names: []string{"alpha"}, Services: []serviceExportSpec{{Name: "alpha", HTTPText: &serviceExportText{Body: "中\x00\n<script>\u2028"}}}}
	small, e := renderServiceConfigExport(context.Background(), snap, serviceConfigExportBytes)
	if e != nil {
		t.Fatal(e)
	}
	exact, e := renderServiceConfigExport(context.Background(), snap, len(small.Body))
	if e != nil || !bytes.Equal(exact.Body, small.Body) {
		t.Fatal("exact cap", e)
	}
	out, e := renderServiceConfigExport(context.Background(), snap, len(small.Body)-1)
	code(t, e, "service_export_limit")
	if len(out.Body) != 0 {
		t.Fatal("partial output")
	}
	snap.Services[0].HTTPText.Body += strings.Repeat("x", serviceConfigExportBytes-len(small.Body))
	out, e = renderServiceConfigExport(context.Background(), snap, serviceConfigExportBytes)
	if e != nil || len(out.Body) != serviceConfigExportBytes {
		t.Fatal("8MiB exact", len(out.Body), e)
	}
	snap.Services[0].HTTPText.Body += "x"
	out, e = renderServiceConfigExport(context.Background(), snap, serviceConfigExportBytes)
	code(t, e, "service_export_limit")
	if len(out.Body) != 0 {
		t.Fatal("partial oversized artifact")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, e = renderServiceConfigExport(ctx, snap, serviceConfigExportBytes)
	if e != context.Canceled || len(out.Body) != 0 {
		t.Fatal(e)
	}
	// Cancel at the second actual Write, including punctuation/header writes.
	cc := &serviceExportCountingContext{Context: context.Background(), after: 2}
	out, e = renderServiceConfigExport(cc, snap, serviceConfigExportBytes)
	if e != context.Canceled || cc.calls != 2 || len(out.Body) != 0 {
		t.Fatal("writer bypass", cc.calls, e)
	}
	if _, ok := any(&serviceExportBuffer{}).(io.StringWriter); ok {
		t.Fatal("promoted unbounded WriteString")
	}
}

type serviceExportCountingContext struct {
	context.Context
	calls, after int
}

func (c *serviceExportCountingContext) Err() error {
	c.calls++
	if c.calls >= c.after {
		return context.Canceled
	}
	return nil
}

// A test-only context executes once at the first real rendering Write outside
// g.mu. It leaves production calls intact and introduces no private-read hook.
type serviceExportRenderContext struct {
	context.Context
	g    *Gateway
	once bool
	fn   func()
}

func (c *serviceExportRenderContext) Err() error {
	// Channel occupancy alone is insufficient with concurrent calls: another
	// export could own the slot while this context is still at method entry.
	pcs := make([]uintptr, 16)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	inWriter := false
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, ".(*serviceExportBuffer).Write") {
			inWriter = true
			break
		}
		if !more {
			break
		}
	}
	if !c.once && inWriter && c.g.mu.TryLock() {
		c.g.mu.Unlock()
		c.once = true
		c.fn()
	}
	return c.Context.Err()
}

func TestServiceConfigExportFinalConfigVersion(t *testing.T) {
	g := openTest(t)
	g.state.Services = []Spec{{Name: "alpha"}}
	ctx := &serviceExportRenderContext{Context: context.Background(), g: g, fn: func() { g.mu.Lock(); g.state.Version++; g.mu.Unlock() }}
	out, e := g.ExportServiceConfiguration(ctx, owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
	code(t, e, "config_conflict")
	if !ctx.once || len(out.Body) != 0 || len(g.serviceConfigExportBudget) != 0 {
		t.Fatal("version fence or budget release", ctx.once)
	}
}
func TestServiceConfigExportFinalPrincipal(t *testing.T) {
	g := openTest(t)
	book := fixtureIdentity(t)
	g.state.Identity = &book
	g.state.Services = []Spec{{Name: "alpha"}}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "export-session")
	if e != nil {
		t.Fatal(e)
	}
	ctx := &serviceExportRenderContext{Context: context.Background(), g: g, fn: func() { g.RevokeAccountSession(p) }}
	out, e := g.ExportServiceConfiguration(ctx, p, ServiceConfigExportRequest{Names: []string{"alpha"}})
	code(t, e, "unauthorized")
	if !ctx.once || len(out.Body) != 0 || len(g.serviceConfigExportBudget) != 0 {
		t.Fatal("principal fence", ctx.once)
	}
}
func TestServiceConfigExportFinalIdentityVersion(t *testing.T) {
	g := openTest(t)
	book := fixtureIdentity(t)
	g.state.Identity = &book
	g.state.Services = []Spec{{Name: "alpha"}}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "export-session")
	if e != nil {
		t.Fatal(e)
	}
	ctx := &serviceExportRenderContext{Context: context.Background(), g: g, fn: func() {
		g.mu.Lock()
		next, err := g.state.Identity.ApplyProfile(p.Actor, g.state.Identity.Version(), "Changed profile only")
		if err != nil {
			t.Fatal(err)
		}
		g.state.Identity = &next
		g.mu.Unlock()
		// ApplyProfile changes identity version, NOT the live principal's auth version.
		if err := g.CheckPrincipal(p); err != nil {
			t.Fatal("identity test accidentally revoked principal", err)
		}
	}}
	out, e := g.ExportServiceConfiguration(ctx, p, ServiceConfigExportRequest{Names: []string{"alpha"}})
	code(t, e, "identity_conflict")
	if !ctx.once || len(out.Body) != 0 || len(g.serviceConfigExportBudget) != 0 {
		t.Fatal("independent identity fence", ctx.once)
	}
}
func TestServiceConfigExportFinalNamesAndCancellation(t *testing.T) {
	for _, mode := range []string{"missing", "access", "cancel", "closed"} {
		t.Run(mode, func(t *testing.T) {
			g := openTest(t)
			g.state.Services = []Spec{{Name: "alpha"}}
			p := Principal{Actor: "v", Session: "v", Role: "viewer", ServiceNames: map[string]bool{"alpha": true}}
			base, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := &serviceExportRenderContext{Context: base, g: g, fn: func() {
				g.mu.Lock()
				defer g.mu.Unlock()
				switch mode {
				case "missing":
					g.state.Services = nil
				case "access":
					delete(p.ServiceNames, "alpha")
				case "cancel":
					cancel()
				case "closed":
					g.closed = true
				}
			}}
			out, e := g.ExportServiceConfiguration(ctx, p, ServiceConfigExportRequest{Names: []string{"alpha"}})
			g.closed = false
			if !ctx.once || e == nil || len(out.Body) != 0 || len(g.serviceConfigExportBudget) != 0 {
				t.Fatal(mode, ctx.once, e)
			}
		})
	}
}

func TestServiceConfigExportBudgetConcurrencyAndRelease(t *testing.T) {
	g := openTest(t)
	g.state.Services = []Spec{{Name: "alpha"}}
	entered, release := make(chan struct{}, 2), make(chan struct{})
	result := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			ctx := &serviceExportRenderContext{Context: context.Background(), g: g, fn: func() { entered <- struct{}{}; <-release }}
			_, e := g.ExportServiceConfiguration(ctx, owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
			result <- e
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatal("exports did not render concurrently outside lock")
		}
	}
	out, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
	code(t, e, "service_export_busy")
	if len(out.Body) != 0 || len(g.exportBudget) != 0 || len(g.auditBudget) != 0 {
		t.Fatal("partial artifact or shared budget")
	}
	close(release)
	for i := 0; i < 2; i++ {
		if e := <-result; e != nil {
			t.Fatal(e)
		}
	}
	if len(g.serviceConfigExportBudget) != 0 {
		t.Fatal("leaked slots")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = g.ExportServiceConfiguration(ctx, owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
	if e != context.Canceled || len(g.serviceConfigExportBudget) != 0 {
		t.Fatal(e)
	}
	// An old hand-built gateway has no new budget; initialization is bounded/lazy.
	manual := &Gateway{now: time.Now, state: diskState{State: State{Services: []Spec{{Name: "alpha"}}}}}
	if _, e := manual.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Names: []string{"alpha"}}); e != nil || cap(manual.serviceConfigExportBudget) != 2 {
		t.Fatal("manual gateway", e)
	}
}

func TestServiceConfigExportNoDurableRuntimeMutationAndFrozenSnapshot(t *testing.T) {
	g := openTest(t)
	g.state.Services = []Spec{{Name: "alpha", HTTPText: &HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "original"}, BackendPool: &BackendPoolPolicy{Targets: []BackendTarget{{Target: "original"}}}}}
	g.state.Jobs = []Job{{Actor: "PRIVATE_JOB_SENTINEL", Key: "PRIVATE_KEY_SENTINEL"}}
	g.state.Keys = map[string]string{"PRIVATE_KEY_SENTINEL": "PRIVATE_SESSION_SENTINEL"}
	g.state.Audit = []Audit{{Actor: "PRIVATE_AUDIT_SENTINEL"}}
	g.state.Snapshots = []ConfigSnapshot{{Services: []Spec{{Name: "PRIVATE_HISTORY_SENTINEL"}}}}
	g.runtime["alpha"] = "PRIVATE_RUNTIME_SENTINEL"
	writer := &failingWriter{path: g.path, at: 1}
	g.writer = writer
	before, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	stateBefore, _ := json.Marshal(g.state)
	runtimeBefore := maps.Clone(g.runtime)
	out, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
	if e != nil {
		t.Fatal(e)
	}
	after, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	stateAfter, _ := json.Marshal(g.state)
	if writer.calls != 0 || !bytes.Equal(before, after) || !bytes.Equal(stateBefore, stateAfter) || !maps.Equal(runtimeBefore, g.runtime) || len(g.plans) != 0 || len(g.forwards) != 0 || len(g.httpListeners) != 0 {
		t.Fatal("export wrote state/runtime/listeners")
	}
	if strings.Contains(string(out.Body), "PRIVATE_") {
		t.Fatal("private state leaked")
	}
	ctx := &serviceExportRenderContext{Context: context.Background(), g: g, fn: func() {
		g.mu.Lock()
		g.state.Services[0].HTTPText.Body = "changed"
		g.state.Services[0].BackendPool.Targets[0].Target = "changed"
		g.mu.Unlock()
	}}
	out, e = g.ExportServiceConfiguration(ctx, owner, ServiceConfigExportRequest{Names: []string{"alpha"}})
	if !ctx.once || e != nil || strings.Contains(string(out.Body), "changed") || !strings.Contains(string(out.Body), "original") {
		t.Fatal("snapshot aliases nested mutable source", ctx.once, e)
	}
}

func TestServiceConfigExportLegalPerServiceEncodingBound(t *testing.T) {
	// A valid maximum-body text service and legal response headers exercise worst
	// JSON escaping for these fields. Persisted state itself is capped at 8MiB;
	// every projected service is a strict field subset of that JSON.
	s := Spec{Name: "escaped", Kind: "http", Listen: "127.0.0.1:18880", HTTPAction: "text", HTTPText: &HTTPTextResponse{Version: "constant-v1", Status: 200, Body: strings.Repeat("<", httpTextBodyMaxBytes)}}
	for i := 0; i < 8; i++ {
		s.HTTPResponseHeaders = append(s.HTTPResponseHeaders, HTTPResponseHeader{Name: fmt.Sprintf("X-Example-%d", i), Value: strings.Repeat("a", 490)})
	}
	if e := validateHTTPText(s); e != nil {
		t.Fatal(e)
	}
	if e := validateResponseHeaders(s); e != nil {
		t.Fatal(e)
	}
	if e := stateCapacity(diskState{State: State{Services: []Spec{s}}}); e != nil {
		t.Fatal(e)
	}
	original, _ := json.Marshal(s)
	projected, _ := json.Marshal(projectSpecForExport(&s))
	if len(projected) > len(original) || len(projected) > stateMaxBytes {
		t.Fatal("projection exceeded legal service/state encoding bound")
	}
	t.Logf("synthetic valid escaped text/header service encoded=%d bytes; legal persisted service JSON upper bound < stateMaxBytes=%d, not an RSS bound; one service Encode + writer checks per write", len(projected), stateMaxBytes)
}
