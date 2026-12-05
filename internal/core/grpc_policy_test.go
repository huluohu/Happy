package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

const grpcPolicyJSON = `{"version":"loopback-h2-v1","maxRPCSeconds":60,"maxConcurrentRPCs":8,"serverName":"localhost"}`

func TestGRPCJSONRejectCrossProtocol(t *testing.T) {
	for _, raw := range []string{`{"kind":"wol","grpc":null}`, `{"kind":"tcp","grpc":` + grpcPolicyJSON + `}`, `{"kind":"grpc","name":"g","listen":"127.0.0.1:23001","target":"127.0.0.1:23002","grpc":` + grpcPolicyJSON + `,"tcpIdleSeconds":0}`} {
		var s Spec
		if e := json.Unmarshal([]byte(raw), &s); e == nil || e.Error() != "grpc_policy_invalid" {
			t.Errorf("want grpc_policy_invalid, got %v", e)
		}
	}
}
func TestGRPCForwardWired(t *testing.T) {
	s := grpcTestSpec(t, "127.0.0.1:23002", "")
	if serviceKind(Spec{}) != "tcp" || serviceKind(s) != "grpc" {
		t.Fatal("kind changed")
	}
	f, e := newForward(s, make(chan struct{}, 128))
	if e != nil {
		t.Fatal(e)
	}
	defer f.close()
	if f.grpc == nil || f.shared != nil || isHTTPService(s) || f.server != f.grpc.server {
		t.Fatal("wrong owner")
	}
	f.start()
	f.setSpec(copySpec(s))
	if !f.healthy() {
		t.Fatal("same policy closed")
	}
	changed := copySpec(s)
	changed.GRPC.MaxRPCSeconds++
	f.setSpec(changed)
	if f.healthy() || digest(f.spec) != digest(s) {
		t.Fatal("live policy changed")
	}
}

func TestGRPCPolicyBoundaries(t *testing.T) {
	for _, change := range []struct {
		key    string
		values []string
	}{
		{"version", []string{`"bad"`, `null`, `0`}}, {"maxRPCSeconds", []string{`0`, `-1`, `301`, `1.5`, `1e999`, `"1"`, `null`}}, {"maxConcurrentRPCs", []string{`0`, `17`, `null`}}, {"serverName", []string{`""`, `"LOCALHOST"`, `"a."`, `"a_b"`, `"*.a"`, `"é"`, `" a"`, `"a:1"`, `"-a"`, `"a-"`, `"a..b"`, `null`}}, {"rootPEM", []string{`null`, `"garbage"`}},
	} {
		for _, value := range change.values {
			t.Run(change.key+value, func(t *testing.T) {
				var m map[string]json.RawMessage
				json.Unmarshal([]byte(grpcPolicyJSON), &m)
				m[change.key] = json.RawMessage(value)
				b, _ := json.Marshal(m)
				var p GRPCPolicy
				if e := json.Unmarshal(b, &p); e == nil || e.Error() != "grpc_policy_invalid" {
					t.Fatalf("got %v", e)
				}
			})
		}
	}
	for _, key := range []string{"version", "maxRPCSeconds", "maxConcurrentRPCs", "serverName"} {
		var m map[string]json.RawMessage
		json.Unmarshal([]byte(grpcPolicyJSON), &m)
		delete(m, key)
		b, _ := json.Marshal(m)
		var p GRPCPolicy
		if json.Unmarshal(b, &p) == nil {
			t.Error("missing", key)
		}
	}
	for _, raw := range []string{grpcPolicyJSON[:len(grpcPolicyJSON)-1] + `,"Version":"loopback-h2-v1"}`, grpcPolicyJSON[:len(grpcPolicyJSON)-1] + `,"version":"loopback-h2-v1"}`, grpcPolicyJSON[:len(grpcPolicyJSON)-1] + `,"unknown":1}`} {
		var p GRPCPolicy
		if json.Unmarshal([]byte(raw), &p) == nil {
			t.Error("bad keys")
		}
	}
	for _, seconds := range []int{1, 300} {
		for _, concurrent := range []int{1, 16} {
			p := GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: seconds, MaxConcurrentRPCs: concurrent, ServerName: "127.0.0.1"}
			if e := validateGRPCPolicy(&p); e != nil {
				t.Fatal(e)
			}
		}
	}
	p := GRPCPolicy{Version: "original"}
	if json.Unmarshal([]byte(`{"version":"changed","maxRPCSeconds":"bad"}`), &p) == nil || p.Version != "original" {
		t.Fatal("failed decode mutated receiver")
	}
}
func validGRPCSpec() Spec {
	return Spec{Kind: "grpc", Name: "g", Listen: "127.0.0.1:23001", Target: "127.0.0.1:23002", GRPC: &GRPCPolicy{Version: "loopback-h2-v1", MaxRPCSeconds: 60, MaxConcurrentRPCs: 8, ServerName: "localhost"}}
}
func TestGRPCSpecEndpoints(t *testing.T) {
	s := validGRPCSpec()
	if e := validateGRPCSpec(s); e != nil {
		t.Fatal(e)
	}
	if e := validate(s); e != nil {
		t.Fatal("Gateway rejected validated gRPC", e)
	}
	for _, addr := range []string{"localhost:23001", "127.0.0.2:23001", "[::1]:23001", "127.0.0.1:023001", "127.0.0.1:1023", "127.0.0.1:65536", "http://127.0.0.1:23001", " 127.0.0.1:23001", s.Target} {
		s := validGRPCSpec()
		s.Listen = addr
		if validateGRPCSpec(s) == nil {
			t.Error(addr)
		}
	}
}
func TestGRPCCopyDigest(t *testing.T) {
	s := validGRPCSpec()
	c := copySpec(s)
	d := digest(s)
	s.GRPC.ServerName = "changed"
	if c.GRPC.ServerName != "localhost" || digest(s) == d {
		t.Fatal("copy/digest")
	}
}

func TestGRPCSpecFieldClassification(t *testing.T) {
	allowed := "GRPC Kind Name Listen Target Enabled FrontendProtocol HTTPHost"
	excluded := "CloudflareDNS WebDAV HTTPText WOL HTTPTransfer HTTPAuth StaticPolicy BackendPool BackendDNS HTTPPlaintext STUN HTTPCORS HTTPResponseHeaders HTTPAction HTTPRedirectURL HTTPRedirectStatus HTTPRedirectQuery HTTPPreserveHost HTTPForwardHeaders HTTPPathPrefix HTTPStripPrefix Network DDNS CertificateSHA256 CertificatePEM IPDBPriority Database TCPMaxConnections TCPIdleSeconds UDPIdleSeconds UDPMaxSessions Site SiteDigest WebSocket WebSocketMaxSeconds UpstreamScheme TLSRootPEM TLSServerName"
	classification := map[string]bool{}
	for _, n := range strings.Fields(allowed + " " + excluded) {
		classification[n] = true
	}
	typ := reflect.TypeOf(Spec{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !classification[f.Name] {
			t.Fatalf("unclassified %s", f.Name)
		}
		if strings.Contains(" "+allowed+" ", " "+f.Name+" ") {
			continue
		}
		key := strings.Split(f.Tag.Get("json"), ",")[0]
		zero, _ := json.Marshal(reflect.Zero(f.Type).Interface())
		for _, value := range []string{string(zero), "null"} {
			b, _ := json.Marshal(validGRPCSpec())
			raw := string(b[:len(b)-1]) + `,"` + key + `":` + value + `}`
			var s Spec
			if e := json.Unmarshal([]byte(raw), &s); e == nil || e.Error() != "grpc_policy_invalid" {
				t.Fatalf("%s %s: %v", key, value, e)
			}
		}
		s := validGRPCSpec()
		v := reflect.ValueOf(&s).Elem().Field(i)
		switch v.Kind() {
		case reflect.Pointer:
			v.Set(reflect.New(v.Type().Elem()))
		case reflect.String:
			v.SetString("x")
		case reflect.Bool:
			v.SetBool(true)
		case reflect.Int:
			v.SetInt(1)
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		default:
			t.Fatalf("new field type %v", f)
		}
		if validateGRPCSpec(s) == nil {
			t.Fatalf("nonzero %s", f.Name)
		}
	}
}
func TestGRPCJSONNonGRPCKinds(t *testing.T) {
	for _, kind := range []string{"", "tcp", "http", "static", "udp", "wol", "ddns", "stun", "unknown"} {
		for _, policy := range []string{"null", grpcPolicyJSON} {
			raw := `{"kind":"` + kind + `","grpc":` + policy + `}`
			var s Spec
			if e := json.Unmarshal([]byte(raw), &s); e == nil || e.Error() != "grpc_policy_invalid" {
				t.Fatalf("%s: %v", kind, e)
			}
		}
	}
}
func TestGRPCPolicyPEM(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1, 0)}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	valid := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for _, root := range []string{"", valid, strings.Repeat(valid, 8), " \t\r\n" + valid + " \t\r\n"} {
		p := validGRPCSpec().GRPC
		p.RootPEM = root
		if e := validateGRPCPolicy(p); e != nil {
			t.Fatal(e)
		}
	}
	for _, root := range []string{strings.Repeat(valid, 9), "junk" + valid, "-----BEGIN CERTIFICATE-----\ninvalid\n" + valid, valid + "junk", "\v" + valid, strings.Repeat(" ", 16385), " ", valid + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"X": "Y"}, Bytes: der}))} {
		p := validGRPCSpec().GRPC
		p.RootPEM = root
		if validateGRPCPolicy(p) == nil {
			t.Fatal("accepted invalid PEM")
		}
	}
}
func TestGRPCPolicyDNSLengths(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 63), strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)} {
		p := validGRPCSpec().GRPC
		p.ServerName = name
		if validateGRPCPolicy(p) != nil {
			t.Fatal("valid boundary")
		}
	}
	for _, name := range []string{strings.Repeat("a", 64), strings.Repeat("a.", 127) + "a"} {
		p := validGRPCSpec().GRPC
		p.ServerName = name
		if validateGRPCPolicy(p) == nil {
			t.Fatal("invalid boundary")
		}
	}
}
func TestGRPCCopyEveryDigestField(t *testing.T) {
	s := validGRPCSpec()
	base := digest(s)
	for _, field := range []string{"Version", "MaxRPCSeconds", "MaxConcurrentRPCs", "ServerName", "RootPEM"} {
		c := copySpec(s)
		v := reflect.ValueOf(c.GRPC).Elem().FieldByName(field)
		if v.Kind() == reflect.String {
			v.SetString("changed")
		} else {
			v.SetInt(2)
		}
		if digest(c) == base || reflect.DeepEqual(c.GRPC, s.GRPC) {
			t.Fatal(field)
		}
	}
}
func TestGRPCSpecExportExcluded(t *testing.T) {
	s := validGRPCSpec()
	s.GRPC.RootPEM = "GRPC_SECRET_SENTINEL"
	b, _ := json.Marshal(projectSpecForExport(&s))
	if strings.Contains(string(b), `"grpc":`) || strings.Contains(string(b), "GRPC_SECRET_SENTINEL") {
		t.Fatal("projection leak")
	}
	g := openTest(t)
	g.state.Services = []Spec{s}
	_, e := g.ExportServiceConfiguration(context.Background(), owner, ServiceConfigExportRequest{Version: g.state.Version, Names: []string{s.Name}})
	if e == nil {
		t.Fatal("ordinary export accepted grpc")
	}
}

func TestGRPCJSONPolicyAlias(t *testing.T) {
	for _, raw := range []string{`{"kind":"tcp","GRPC":null}`, `{"kind":"wol","Grpc":{}}`} {
		var s Spec
		if e := json.Unmarshal([]byte(raw), &s); e == nil || e.Error() != "grpc_policy_invalid" {
			t.Fatalf("got %v", e)
		}
	}
}

func TestGRPCJSONValidPolicy(t *testing.T) {
	for _, root := range []string{"", `,"rootPEM":""`} {
		raw := `{"kind":"grpc","name":"g","listen":"127.0.0.1:23001","target":"127.0.0.1:23002","grpc":` + grpcPolicyJSON[:len(grpcPolicyJSON)-1] + root + `}}`
		var s Spec
		if e := json.Unmarshal([]byte(raw), &s); e != nil {
			t.Fatal(e)
		}
		if s.Enabled || s.GRPC == nil {
			t.Fatal("defaults")
		}
	}
}

// grpc must replace a reused receiver, unlike the legacy non-grpc omission merge.
func TestGRPCJSONReceiverIsolation(t *testing.T) {
	raw, _ := json.Marshal(validGRPCSpec())
	for _, old := range []Spec{{Site: "old-site"}, {Name: "original", Kind: "http", HTTPText: &HTTPTextResponse{}}, {Kind: "tcp", TCPIdleSeconds: 17, Enabled: true}} {
		t.Run(old.Kind+old.Site, func(t *testing.T) {
			s := old
			if e := json.Unmarshal(raw, &s); e != nil {
				t.Fatalf("clean grpc replacement failed: %v", e)
			}
			if !reflect.DeepEqual(s, validGRPCSpec()) {
				t.Fatalf("grpc retained old fields: %#v", s)
			}
			if e := validateGRPCSpec(s); e != nil {
				t.Fatalf("returned invalid model: %v", e)
			}
		})
	}
}
func TestGRPCJSONReceiverFailureAtomic(t *testing.T) {
	raw, _ := json.Marshal(validGRPCSpec())
	for _, bad := range []string{
		strings.Replace(string(raw), `"maxRPCSeconds":60`, `"maxRPCSeconds":0`, 1),
		strings.Replace(string(raw), `"target":"127.0.0.1:23002"`, `"target":"localhost:23002"`, 1),
		string(raw[:len(raw)-1]) + `,"httpText":null}`,
		string(raw[:len(raw)-1]) + `,"site":""}`,
		string(raw[:len(raw)-1]) + `,"name":"duplicate"}`,
		strings.Replace(string(raw), `"grpc":{`, `"grpc":null,"discarded":{`, 1),
	} {
		s := Spec{Name: "original", Kind: "http", Site: "old-site", HTTPText: &HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "original"}, GRPC: &GRPCPolicy{Version: "old"}}
		before := copySpec(s)
		if e := json.Unmarshal([]byte(bad), &s); e == nil || e.Error() != "grpc_policy_invalid" {
			t.Fatalf("wrong error: %v", e)
		}
		if !reflect.DeepEqual(s, before) {
			t.Fatal("failed grpc decode mutated receiver")
		}
	}
}
func TestGRPCJSONLegacyOmissionMerge(t *testing.T) {
	s := Spec{Name: "old", Kind: "http", Target: "127.0.0.1:23002", Site: "old-site"}
	if e := json.Unmarshal([]byte(`{"name":"new"}`), &s); e != nil {
		t.Fatal(e)
	}
	if s.Name != "new" || s.Kind != "http" || s.Target != "127.0.0.1:23002" || s.Site != "old-site" {
		t.Fatal("legacy omission merge changed")
	}
}
