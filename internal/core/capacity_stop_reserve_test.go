package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Seed only an explicitly synthetic ordinary history. The original three RED
// tests separately generate their history through actual approved operations.
func reserveStopSeed(t *testing.T, g *Gateway) {
	t.Helper()
	g.mu.Lock()
	defer g.mu.Unlock()
	for len(g.state.Snapshots) < 128 {
		g.state.Snapshots = append(g.state.Snapshots, ConfigSnapshot{Version: uint64(len(g.state.Snapshots)), Services: clone(g.state).Services})
	}
	g.state.Version, g.state.AppliedVersion = 128, 128
	if err := save(g.path, g.state); err != nil {
		t.Fatal(err)
	}
}

type reserveStopWriter struct {
	path   string
	images []diskState
}

func (w *reserveStopWriter) Save(s diskState) error {
	w.images = append(w.images, clone(s))
	return save(w.path, s)
}

func TestReserveStopCanonicalProjectionAndTransaction(t *testing.T) {
	for _, kind := range []string{"tcp", "http", "static"} {
		t.Run(kind, func(t *testing.T) {
			g := openTest(t)
			s := spec(t)
			if kind == "http" {
				s.Kind = "http"
			}
			if kind == "static" {
				s = staticSpec(t, g, "reserve-site")
			}
			capacityStopApply(t, g, owner, s, "reserve-start")
			original := clone(g.state).Services[0]
			reserveStopSeed(t, g)
			oldHistory, _ := json.Marshal(g.state.Snapshots)
			draft := copySpec(original)
			draft.Enabled = false
			if kind == "tcp" {
				draft.Kind = "tcp"
			}
			if kind == "http" {
				draft.HTTPAction = "proxy"
				draft.HTTPForwardHeaders = "strip"
				draft.UpstreamScheme = "http"
				draft.HTTPResponseHeaders = []HTTPResponseHeader{}
			}
			if kind == "static" {
				draft.SiteDigest = ""
			}
			plan, err := g.Preview(owner, draft)
			if err != nil {
				t.Fatal("UI-equivalent disable rejected", err)
			}
			want := copySpec(original)
			want.Enabled = false
			if !reflect.DeepEqual(plan.After, want) {
				t.Fatalf("review does not retain exact original: got=%+v want=%+v", plan.After, want)
			}
			w := &reserveStopWriter{path: g.path}
			g.writer = w
			job, err := g.Execute(owner, plan.ID, "reserve-disable")
			if err != nil || job.Status != "succeeded" {
				t.Fatal(job, err)
			}
			if len(w.images) != 2 {
				t.Fatalf("want desired-first two writes, got %d", len(w.images))
			}
			for i, img := range w.images {
				if img.Services[0].Enabled || len(img.Snapshots) != 129 || img.Version != 129 || img.Keys[owner.Actor+":reserve-disable"] != job.ID {
					t.Fatalf("unsafe durable phase%d", i)
				}
			}
			if w.images[0].Jobs[len(w.images[0].Jobs)-1].Status != "running" || w.images[1].Jobs[len(w.images[1].Jobs)-1].Status != "succeeded" {
				t.Fatal("wrong receipt phases")
			}
			retained, _ := json.Marshal(g.state.Snapshots[:128])
			if !bytes.Equal(retained, oldHistory) {
				t.Fatal("ordinary history changed")
			}
			if !reflect.DeepEqual(g.state.Services[0], want) {
				t.Fatal("persisted stop changed original fields")
			}
			capacityStopAssertClosed(t, s.Listen)
			retry, err := g.Execute(owner, plan.ID, "reserve-disable")
			if err != nil || retry.ID != job.ID || len(w.images) != 2 {
				t.Fatal("original key replayed stop", retry, err)
			}
			path := g.path
			g.Close()
			restored, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer restored.Close()
			if restored.state.Services[0].Enabled || len(restored.state.Snapshots) != 129 {
				t.Fatal("stop not durable")
			}
		})
	}
}

func TestReserveStopRejectsBorrowingAndInvalidApprovals(t *testing.T) {
	for _, mode := range []string{"create", "reenable", "noop", "target-edit", "listen-edit", "restore", "cancelled", "expired", "stale", "viewer", "scope"} {
		t.Run(mode, func(t *testing.T) {
			g := openTest(t)
			s := spec(t)
			capacityStopApply(t, g, owner, s, "negative-start")
			reserveStopSeed(t, g)
			before, _ := os.ReadFile(g.path)
			d := s
			d.Enabled = false
			p := owner
			switch mode {
			case "create":
				d.Name = "another"
			case "reenable", "noop":
				d.Enabled = true
			case "target-edit":
				d.Target = echo(t)
			case "listen-edit":
				d.Listen = freeAddress(t)
			case "viewer":
				p.Role = "viewer"
			case "scope":
				p.Scoped = true
				p.ServiceNames = map[string]bool{"another": true}
			}
			var plan Plan
			var err error
			if mode == "restore" {
				plan, err = g.previewWithRestore(p, d, nil, &objectRestoreApproval{Operation: "ipdb.restore", BaseVersion: g.state.Version})
			} else {
				plan, err = g.Preview(p, d)
			}
			if mode == "cancelled" || mode == "expired" || mode == "stale" {
				if err != nil {
					t.Fatal("valid stop preview", err)
				}
				switch mode {
				case "cancelled":
					if e := g.Cancel(owner, plan.ID); e != nil {
						t.Fatal(e)
					}
				case "expired":
					g.mu.Lock()
					g.now = func() time.Time { return time.Now().Add(3 * time.Minute) }
					g.mu.Unlock()
				case "stale":
					g.mu.Lock()
					g.state.Version++
					g.mu.Unlock()
				}
				_, err = g.Execute(owner, plan.ID, "negative-stop")
			}
			if err == nil {
				t.Fatal("reserve admitted", mode)
			}
			after, _ := os.ReadFile(g.path)
			if !bytes.Equal(before, after) {
				t.Fatal("rejected request wrote disk")
			}
			assertEcho(t, s.Listen)
		})
	}
}

func TestReserveStopWriteUncertainty(t *testing.T) {
	for _, at := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("write%d-after%t", at, after), func(t *testing.T) {
				g := openTest(t)
				s := spec(t)
				capacityStopApply(t, g, owner, s, "fault-start")
				reserveStopSeed(t, g)
				d := s
				d.Enabled = false
				plan, err := g.Preview(owner, d)
				if err != nil {
					t.Fatal(err)
				}
				g.writer = &failingWriter{path: g.path, at: at, after: after}
				_, err = g.Execute(owner, plan.ID, "fault-stop")
				code(t, err, "outcome_unknown")
				capacityStopAssertClosed(t, s.Listen)
				j, err := g.Execute(owner, plan.ID, "fault-stop")
				if err != nil || j.Status != "unknown" || !g.state.WriteBlocked {
					t.Fatal("uncertainty identity lost", j, err)
				}
				if _, err = g.Preview(owner, d); err == nil {
					t.Fatal("uncertainty did not fence writes")
				}
				path := g.path
				g.Close()
				reopened, err := Open(path)
				if err != nil {
					t.Fatal("reopen", err)
				}
				defer reopened.Close()
				wantEnabled := at == 1 && !after
				if reopened.state.Services[0].Enabled != wantEnabled {
					t.Fatal("reopen fabricated disk outcome")
				}
				if wantEnabled {
					assertEcho(t, s.Listen)
					if len(reopened.state.Snapshots) != 128 {
						t.Fatal("uncommitted history fabricated")
					}
				} else {
					capacityStopAssertClosed(t, s.Listen)
					if len(reopened.state.Snapshots) != 129 {
						t.Fatal("committed history lost")
					}
				}
			})
		}
	}
}

func reserveHistoryFixture() diskState {
	s := diskState{State: State{Schema: 2, Version: 129, AppliedVersion: 129, Services: []Spec{{Name: "tail", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: false}}, Jobs: []Job{}, Audit: []Audit{}, Snapshots: []ConfigSnapshot{}}, Keys: map[string]string{}}
	original := s.Services[0]
	original.Enabled = true
	for i := 0; i < 129; i++ {
		s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: uint64(i), Services: []Spec{original}})
	}
	return s
}
func TestReserveStopHistoryValidation(t *testing.T) {
	for _, mode := range []string{"valid", "reenable", "noop", "edit", "insert", "delete", "version-gap", "overflow", "257", "service129", "jobs10001", "keys10001", "audit20001", "ordinary-pending"} {
		t.Run(mode, func(t *testing.T) {
			s := reserveHistoryFixture()
			valid := mode == "valid" || mode == "ordinary-pending"
			switch mode {
			case "reenable", "noop":
				s.Services[0].Enabled = true
			case "edit":
				s.Services[0].Target = "127.0.0.1:19091"
			case "insert":
				v := s.Services[0]
				v.Name = "inserted"
				s.Services = append(s.Services, v)
			case "delete":
				s.Services = nil
			case "version-gap":
				s.Version++
			case "overflow":
				s.Snapshots[128].Version = ^uint64(0)
				s.Version = 0
				s.AppliedVersion = 0
			case "257":
				for len(s.Snapshots) < 257 {
					s.Snapshots = append(s.Snapshots, s.Snapshots[128])
				}
			case "service129":
				for len(s.Services) < 129 {
					v := s.Services[0]
					v.Name = fmt.Sprintf("service%d", len(s.Services))
					s.Services = append(s.Services, v)
				}
			case "jobs10001":
				s.Jobs = make([]Job, 10001)
			case "keys10001":
				for i := 0; i < 10001; i++ {
					s.Keys[fmt.Sprint(i)] = "x"
				}
			case "audit20001":
				s.Audit = make([]Audit, 20001)
			case "ordinary-pending":
				s.Snapshots = s.Snapshots[:128]
				s.Snapshots[127].Version = s.Version
			}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "state.json")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err = load(path)
			if (err == nil) != valid {
				t.Fatalf("load valid=%t got %v", valid, err)
			}
			_, err = localDecodeState(raw)
			if (err == nil) != valid {
				t.Fatalf("local decode valid=%t got %v", valid, err)
			}
			inspected := inspectRecoveryState(raw)
			if (inspected.Format != "invalid") != valid {
				t.Fatalf("inspection valid=%t got %+v", valid, inspected)
			}
		})
	}
}

func TestReserveStopCapacityPrecedesFirstWrite(t *testing.T) {
	for _, mode := range []string{"bytes", "jobs", "keys", "audit", "pending-audit"} {
		t.Run(mode, func(t *testing.T) {
			g := openTest(t)
			s := spec(t)
			capacityStopApply(t, g, owner, s, "budget-start")
			reserveStopSeed(t, g)
			d := s
			d.Enabled = false
			plan, err := g.Preview(owner, d)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "bytes":
				g.state.Runtime = map[string]string{"padding": strings.Repeat("x", stateMaxBytes)}
			case "jobs":
				g.state.Jobs = make([]Job, 10000)
			case "keys":
				for len(g.state.Keys) < 10000 {
					g.state.Keys[fmt.Sprint(len(g.state.Keys))] = "x"
				}
			case "audit":
				g.state.Audit = make([]Audit, 20000)
			case "pending-audit":
				g.state.Audit = make([]Audit, 19999)
				g.state.Jobs = append(g.state.Jobs, Job{ID: "running-other", Status: "running"})
			}
			w := &reserveStopWriter{path: g.path}
			g.writer = w
			_, err = g.Execute(owner, plan.ID, "budget-stop")
			if err == nil || len(w.images) != 0 {
				t.Fatal("exhausted capacity reached first write", err, len(w.images))
			}
			assertEcho(t, s.Listen)
		})
	}
}

func TestReserveStopPlainHTTPAndUDP(t *testing.T) {
	t.Run("http", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "LIVE") }))
		defer upstream.Close()
		g := openTest(t)
		s := Spec{Name: "plain", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true}
		capacityStopApply(t, g, owner, s, "http-start")
		reserveStopSeed(t, g)
		res, err := http.Get("http://" + s.Listen)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		d := s
		d.Enabled = false
		capacityStopApply(t, g, owner, d, "http-stop")
		capacityStopAssertClosed(t, s.Listen)
	})
	t.Run("udp", func(t *testing.T) {
		target, _ := udpFixture(t)
		g := openTest(t)
		s := udpSpec(t, target.LocalAddr().String())
		capacityStopApply(t, g, owner, s, "udp-start")
		reserveStopSeed(t, g)
		c := udpClient(t, s.Listen)
		udpEcho(t, c, []byte("live"))
		d := s
		d.Enabled = false
		capacityStopApply(t, g, owner, d, "udp-stop")
		c.SetDeadline(time.Now().Add(100 * time.Millisecond))
		c.Write([]byte("stopped"))
		var b [16]byte
		if _, err := c.Read(b[:]); err == nil {
			t.Fatal("stopped UDP echoed")
		}
		listener, err := net.ListenPacket("udp4", s.Listen)
		if err != nil {
			t.Fatal("UDP listener not released", err)
		}
		listener.Close()
	})
}

func TestReserveStopFullMonotonicTail(t *testing.T) {
	s := reserveHistoryFixture()
	s.Version, s.AppliedVersion = 128, 128
	s.Snapshots = s.Snapshots[:128]
	s.Services = nil
	for i := 0; i < 128; i++ {
		s.Services = append(s.Services, Spec{Name: fmt.Sprintf("tail-%03d", i), Listen: fmt.Sprintf("127.0.0.1:%d", 20000+i), Target: "127.0.0.1:19090", Enabled: true})
	}
	ordinary, _ := json.Marshal(s.Snapshots)
	for i := 0; i < 128; i++ {
		previous := clone(s)
		s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: s.Version, Services: previous.Services})
		s.Services = append([]Spec{}, previous.Services...)
		s.Services[i].Enabled = false
		s.Version++
		s.AppliedVersion = s.Version
		if !configurationHistoryValid(s) {
			t.Fatalf("valid monotonic tail rejected at%d", i)
		}
	}
	if len(s.Snapshots) != 256 || s.Version != 256 {
		t.Fatal("reserve did not span128 transitions")
	}
	retained, _ := json.Marshal(s.Snapshots[:128])
	if !bytes.Equal(retained, ordinary) {
		t.Fatal("ordinary snapshots changed")
	}
	raw, _ := json.Marshal(s)
	path := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(path, raw, 0600)
	if _, err := load(path); err != nil {
		t.Fatal("256-snapshot state failed load", err)
	}
	if _, err := localDecodeState(raw); err != nil {
		t.Fatal("256-snapshot state failed recovery decode", err)
	}
	for _, mode := range []string{"repeat", "reenable", "reorder", "edit-tail", "numeric"} {
		t.Run(mode, func(t *testing.T) {
			bad := clone(s)
			switch mode {
			case "repeat":
				bad.Snapshots = append(bad.Snapshots, ConfigSnapshot{Version: bad.Version, Services: bad.Services})
				bad.Version++
				bad.AppliedVersion = bad.Version
			case "reenable":
				bad.Services[0].Enabled = true
			case "reorder":
				bad.Services[0], bad.Services[1] = bad.Services[1], bad.Services[0]
			case "edit-tail":
				bad.Snapshots[150].Services[5].Target = "127.0.0.1:19091"
			case "numeric":
				bad.Version = configurationMaxVersion + 1
				bad.AppliedVersion = 0
			}
			if configurationHistoryValid(bad) {
				t.Fatal("malformed monotonic reserve accepted")
			}
		})
	}
}

func TestReserveStopReplacementVersusInsertion(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "replace-start")
	for i := 1; i < 128; i++ {
		d := s
		d.Name = fmt.Sprintf("disabled-%d", i)
		d.Enabled = false
		g.state.Services = append(g.state.Services, d)
	}
	edited := s
	edited.Enabled = false
	edited.Target = echo(t)
	plan, err := g.Preview(owner, edited)
	if err != nil {
		t.Fatal("ordinary replacement at service cap", err)
	}
	if _, err = g.Execute(owner, plan.ID, "replace-at-cap"); err != nil {
		t.Fatal(err)
	}
	created := edited
	created.Name = "new-name"
	if _, err = g.Preview(owner, created); err == nil {
		t.Fatal("insertion borrowed replacement admission")
	}
}

func TestReserveStopSharedReservationAndUncertainty(t *testing.T) {
	for _, fault := range []bool{false, true} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "PUBLIC"+r.URL.Path) }))
			defer up.Close()
			g := openTest(t)
			address := freeAddress(t)
			target := strings.TrimPrefix(up.URL, "http://")
			root := sharedSpec(t, "public-root", address, "business.test", target, "")
			leaf := sharedSpec(t, "reserved-leaf", address, "business.test", target, "/private")
			capacityStopApply(t, g, owner, root, "root-start")
			capacityStopApply(t, g, owner, leaf, "leaf-start")
			reserveStopSeed(t, g)
			leaf.Enabled = false
			plan, err := g.Preview(owner, leaf)
			if err != nil {
				t.Fatal(err)
			}
			if fault {
				g.writer = &failingWriter{path: g.path, at: 1}
			}
			_, err = g.Execute(owner, plan.ID, "leaf-stop")
			if fault {
				code(t, err, "outcome_unknown")
			} else if err != nil {
				t.Fatal(err)
			}
			if status, body := sharedGet(t, root, "/private/secret"); status != 503 || strings.Contains(body, "PUBLIC") {
				t.Fatal("reserved stop fell back into public sibling", status, body)
			}
			if status, body := sharedGet(t, root, "/public"); status != 200 || body != "PUBLIC/public" {
				t.Fatal("plain sibling unexpectedly stopped", status, body)
			}
		})
	}
}

func TestReserveStopClosesEstablishedTCP(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "held-start")
	reserveStopSeed(t, g)
	conn, err := net.DialTimeout("tcp", s.Listen, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	conn.Write([]byte("hello"))
	var b [5]byte
	if _, err = conn.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	s.Enabled = false
	capacityStopApply(t, g, owner, s, "held-stop")
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err = conn.Read(b[:]); err == nil {
		t.Fatal("old TCP connection survived stop")
	}
	capacityStopAssertClosed(t, s.Listen)
}

func TestReserveStopCanonicalNegativeFields(t *testing.T) {
	base := Spec{Kind: "http", Name: "strict", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: true, HTTPHost: "business.test:18080", HTTPPathPrefix: "/private", HTTPStripPrefix: true}
	for _, mode := range []string{"host", "path", "strip", "preserve", "forward", "scheme", "tls", "headers", "cors", "auth", "transfer", "network", "content"} {
		t.Run(mode, func(t *testing.T) {
			d := copySpec(base)
			d.Enabled = false
			switch mode {
			case "host":
				d.HTTPHost = "other.test:18080"
			case "path":
				d.HTTPPathPrefix = "/public"
			case "strip":
				d.HTTPStripPrefix = false
			case "preserve":
				d.HTTPPreserveHost = true
			case "forward":
				d.HTTPForwardHeaders = "trusted"
			case "scheme":
				d.UpstreamScheme = "unrecognized"
			case "tls":
				d.TLSRootPEM = "another"
			case "headers":
				d.HTTPResponseHeaders = []HTTPResponseHeader{{Name: "X-Changed", Value: "changed"}}
			case "cors":
				d.HTTPCORS = &HTTPCORSPolicy{Origins: []string{"https://other.test"}, Methods: []string{"GET"}}
			case "auth":
				d.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "session"}
			case "transfer":
				d.HTTPTransfer = transferPolicyFixture()
			case "network":
				d.Network = &NetworkPolicy{Mode: "private-v1"}
			case "content":
				d.CertificateSHA256 = "other"
			}
			if _, ok := exactStopAfter(base, d); ok {
				t.Fatal("significant field ignored", mode)
			}
		})
	}
}

func TestReserveStopSchema19PreservesGuard(t *testing.T) {
	// Reuse the original faithful initializer fixture, not a manually weakened
	// companion or altered custody policy. Setup can remain platform-blocked.
	g, p := fileInitializationGateway(t)
	fileInitRun(t, g, p)
	s := spec(t)
	capacityStopApply(t, g, p, s, "schema19-start")
	reserveStopSeed(t, g)
	before, _ := json.Marshal(g.state.PrivateFiles)
	s.Enabled = false
	capacityStopApply(t, g, p, s, "schema19-stop")
	after, _ := json.Marshal(g.state.PrivateFiles)
	if !bytes.Equal(before, after) || g.state.Schema != 19 {
		t.Fatal("stop changed schema19 guard")
	}
	raw, _ := json.Marshal(g.state)
	if _, err := localDecodeState(raw); err != nil {
		t.Fatal("schema19 stop recovery decode", err)
	}
}

func TestReserveStopSchema19CodecPreservesGuard(t *testing.T) {
	// Codec-only coverage is independent of, and does not replace, the blocked
	// real companion lifecycle test above.
	s := reserveHistoryFixture()
	s.Schema = 19
	book := fixtureIdentity(t)
	s.Identity = &book
	j := Job{Operation: fileInitializeOperation, ID: strings.Repeat("b", 48), PlanID: strings.Repeat("c", 48), Digest: strings.Repeat("d", 64), Actor: book.Accounts()[0].ID, Status: "succeeded", Version: 0, At: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)}
	s.Jobs = append(s.Jobs, j)
	s.Keys[j.Actor+":"+fileInitKey()] = j.ID
	s.PrivateFiles = &privateFilesGuard{Schema: 1, StoreID: "fs-" + strings.Repeat("a", 32), Phase: "ready", PlanID: j.PlanID, JobID: j.ID}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	out, err := localDecodeState(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out.PrivateFiles, s.PrivateFiles) || out.Schema != 19 {
		t.Fatal("guard altered")
	}
	if v := inspectRecoveryState(raw); v.Format != "enrolled" || v.Schema != 19 {
		t.Fatal(v)
	}
	for _, mode := range []string{"missing-guard", "bad-job", "bad-key", "downgrade"} {
		t.Run(mode, func(t *testing.T) {
			bad := clone(s)
			switch mode {
			case "missing-guard":
				bad.PrivateFiles = nil
			case "bad-job":
				bad.PrivateFiles.JobID = strings.Repeat("e", 48)
			case "bad-key":
				delete(bad.Keys, j.Actor+":"+fileInitKey())
			case "downgrade":
				bad.Schema = 18
			}
			malformed, _ := json.Marshal(bad)
			if _, err := localDecodeState(malformed); err == nil {
				t.Fatal("schema19 guard weakened")
			}
		})
	}
}

func TestReserveStopMalformedHistoryBeforeStartup(t *testing.T) {
	s := reserveHistoryFixture()
	address := freeAddress(t)
	for i := range s.Snapshots {
		s.Snapshots[i].Services[0].Listen = address
	}
	s.Services[0].Listen, s.Services[0].Enabled = address, true
	raw, _ := json.Marshal(s)
	path := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(path, raw, 0600)
	if g, err := Open(path); err == nil {
		g.Close()
		t.Fatal("malformed history reached startup")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(raw, after) {
		t.Fatal("malformed history was rewritten")
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal("malformed history opened listener", err)
	}
	listener.Close()
}

func TestReserveStopCannotBorrowAfterStop(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "once-start")
	reserveStopSeed(t, g)
	s.Enabled = false
	capacityStopApply(t, g, owner, s, "once-stop")
	for _, enabled := range []bool{false, true} {
		d := s
		d.Enabled = enabled
		if _, err := g.Preview(owner, d); err == nil {
			t.Fatal("stopped service borrowed reserve", enabled)
		}
	}
}

func TestReserveStopWOLConfiguration(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	s := wolSpec()
	saveWOL(t, g, p, s)
	reserveStopSeed(t, g)
	s.Enabled = false
	plan, err := g.Preview(p, s)
	if err != nil || plan.Operation != "wol.configure" {
		t.Fatal(plan.Operation, err)
	}
	j, err := g.Execute(p, plan.ID, "wol-reserve-stop")
	if err != nil || j.Status != "succeeded" || g.runtime[s.Name] != "stopped" {
		t.Fatal(j, err)
	}
	if len(g.state.Snapshots) != 129 {
		t.Fatal("WOL stop omitted history")
	}
}

func TestReserveStopDNSProjectionRetainsPins(t *testing.T) {
	peer := newBackendDNSPeer(t)
	g, p, _ := accessGateway(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "DNS") }))
	defer upstream.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	s := backendDNSSpec(t, peer)
	s.Target = "upstream.test:" + port
	s.Enabled = true
	capacityStopApply(t, g, p, s, "dns-reserve-start")
	original := clone(g.state).Services[0]
	reserveStopSeed(t, g)
	d := copySpec(original)
	d.Enabled = false
	d.BackendDNS.Addresses = nil
	d.BackendDNS.CNAMEChain = nil
	g.mu.Lock()
	f := g.forwards[s.Name]
	g.mu.Unlock()
	if f == nil || f.backendDNS == nil {
		t.Fatal("missing active DNS runtime")
	}
	guard := f.backendDNS
	var plan Plan
	var err error
	func() {
		// Only this runtime is paused. Its initial/TTL verification otherwise
		// shares the real peer's counter with Preview. Preview's health checks
		// read immutable diagnostics and do not enter this verification gate.
		guard.serial <- struct{}{}
		defer func() { <-guard.serial }()
		if e := guard.ctx.Err(); e != nil {
			t.Fatal("DNS fixture stopped before preview", e)
		}
		before := peer.queries()
		plan, err = g.Preview(p, d)
		if err != nil {
			t.Fatal(err)
		}
		if peer.queries() != before {
			t.Fatal("unchanged disable queried DNS")
		}
		if plan.BackendDNS != nil {
			t.Fatal("unchanged disable produced DNS observation")
		}
		want := original
		want.Enabled = false
		if digest(plan.After) != digest(want) {
			t.Fatal("retained DNS pins changed")
		}
	}()
	if _, err = g.Execute(p, plan.ID, "dns-reserve-stop"); err != nil {
		t.Fatal(err)
	}
	capacityStopAssertClosed(t, s.Listen)
}

func TestReserveStopProtectedTLSLease(t *testing.T) {
	for _, fault := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			// Existing provider-backed TLS/auth/ownership fixture. This is protocol and
			// lifecycle evidence, not the blocked full private-store journey.
			g, p, f, b, client, authority := transferAuthFixture(t)
			path, form := transferNativeForm(t, client, authority, "login")
			form.Set("username", "visitor")
			form.Set("password", "correct horse synthetic business password")
			transferNativePost(t, client, authority, path, form)
			u, _ := url.Parse("https://" + authority + "/")
			cookies := client.Jar.Cookies(u)
			if len(cookies) != 1 {
				t.Fatal("actual business login did not issue session")
			}
			lease := transferBlockedTail(t, f, f.shared, authority, "Cookie: "+cookies[0].String()+"\r\n", true)
			transferStillLive(t, lease)
			reserveStopSeed(t, g)
			d := copySpec(f.spec)
			d.Enabled = false
			plan, err := g.Preview(p, d)
			if err != nil {
				t.Fatal(err)
			}
			if fault > 0 {
				g.writer = &failingWriter{path: g.path, at: fault}
			}
			_, err = g.Execute(p, plan.ID, "protected-reserve-stop")
			if fault > 0 {
				code(t, err, "outcome_unknown")
			} else if err != nil {
				t.Fatal(err)
			}
			transferAssertRevoked(t, lease)
			if b.valid() {
				t.Fatal("disabled business session remains valid")
			}
			res, err := client.Get("https://" + authority + "/private")
			if err != nil {
				if fault == 0 {
					t.Fatal(err)
				}
				return
			}
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode == 200 || strings.Contains(string(body), "buffered tail") {
				t.Fatal("disabled protected route disclosed bytes", res.StatusCode)
			}
			if fault == 0 {
				res, err = client.Get("https://" + authority + "/sibling/ok")
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != 200 {
					t.Fatal("successful independent stop closed sibling", res.StatusCode)
				}
			}
		})
	}
}

func TestReserveStopActualFrontendTLS(t *testing.T) {
	g, p, s, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	client := returnTrustedClient(t, cert, s.Listen)
	res, err := client.Get("https://" + s.HTTPHost + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	reserveStopSeed(t, g)
	if _, err = g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", Enabled: false, Version: g.state.Version}); err == nil {
		t.Fatal("typed TLS operation borrowed stop reserve")
	}
	var d Spec
	for _, stored := range g.state.Services {
		if stored.Name == s.Name {
			d = copySpec(stored)
		}
	}
	d.Enabled = false
	capacityStopApply(t, g, p, d, "actual-tls-reserve-stop")
	capacityStopAssertClosed(t, s.Listen)
}

func TestReserveStopCapacityBoundsOutstandingCompletion(t *testing.T) {
	// This is a serialization bound, not a STUN network or private-store claim.
	// Build an independently specified possible completion larger than the
	// admitted running image and ensure admission reserves its actual bytes.
	pending := reserveHistoryFixture()
	pending.Version = 1000
	pending.AppliedVersion = 999
	pending.Snapshots[128].Version = 999
	pending.Runtime = map[string]string{"padding": ""}
	stop := Job{ID: "stop", PlanID: "stop-plan", Actor: "owner", Service: "tail", Digest: strings.Repeat("a", 64), Status: "running", Version: 1000, At: time.Date(2026, 11, 13, 0, 0, 0, 0, time.UTC)}
	outstanding := Job{ID: "probe", PlanID: "probe-plan", Actor: "owner", Service: "probe", Operation: stunProbeOperation, Digest: strings.Repeat("b", 64), Status: "running", Version: 999, At: stop.At}
	pending.Jobs = []Job{outstanding, stop}
	completed := clone(pending)
	completed.AppliedVersion = 1000
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("test-offset", 14*60*60))
	completed.Jobs[0].Status = "succeeded"
	completed.Jobs[0].STUN = &STUNObservation{Scope: "loopback-only", Server: "127.255.255.255:65535", Mapped: "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535", ObservedAt: at, ElapsedMS: 10000, Attempts: 3, Fingerprint: "absent"}
	completed.Jobs[1].Status = "succeeded"
	completed.Audit = []Audit{{JobID: "probe", Actor: "owner", Service: "probe", Action: stunProbeOperation, Digest: outstanding.Digest, Status: "succeeded", At: at}, {JobID: "stop", Actor: "owner", Service: "tail", Action: "tcp.configure", Digest: stop.Digest, Status: "succeeded", At: at}}
	raw, err := json.Marshal(completed)
	if err != nil {
		t.Fatal(err)
	}
	padding := strings.Repeat("p", stateMaxBytes-stateRecoveryReserve-len(raw)+1)
	pending.Runtime["padding"] = padding
	completed.Runtime["padding"] = padding
	if err = stateCapacity(pending); err != nil {
		t.Fatal("running image should fit", err)
	}
	if err = stateCapacity(completed); err == nil {
		t.Fatal("fixture completion should exceed byte budget")
	}
	if err = reserveStopCapacity(pending, stop); err == nil {
		t.Fatal("admission forgot an outstanding completion")
	}
}

func TestReserveStopExecutesAll128Transitions(t *testing.T) {
	// Start128 real owned loopback listeners from a valid synthetic historical
	// store, then disable every one through real Preview/Execute and disk writes.
	target := echo(t)
	var held []net.Listener
	s := diskState{State: State{Schema: 2, Version: 128, AppliedVersion: 128, Services: []Spec{}, Snapshots: []ConfigSnapshot{}, Jobs: []Job{}, Audit: []Audit{}}, Keys: map[string]string{}}
	for i := 0; i < 128; i++ {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, l)
		s.Services = append(s.Services, Spec{Name: fmt.Sprintf("full-%03d", i), Listen: l.Addr().String(), Target: target, Enabled: true})
	}
	t.Cleanup(func() {
		for _, l := range held {
			l.Close()
		}
	})
	// Reserve admission counts prior versions, not the number of services
	// they contain. Keep distinct historical snapshots without cloning a
	// triangular duplicate of the live fixture on every stop under -race.
	for i := 0; i < 128; i++ {
		history := []Spec{}
		if i > 0 {
			history = append(history, copySpec(s.Services[i-1]))
		}
		s.Snapshots = append(s.Snapshots, ConfigSnapshot{Version: uint64(i), Services: history})
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := save(path, s); err != nil {
		t.Fatal(err)
	}
	for _, l := range held {
		l.Close()
	}
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if len(g.forwards) != 128 {
		t.Fatal("fixture failed to start128 real listeners")
	}
	assertEcho(t, s.Services[0].Listen)
	assertEcho(t, s.Services[127].Listen)
	original, _ := json.Marshal(g.state.Snapshots)
	for i, stored := range s.Services {
		d := copySpec(stored)
		d.Enabled = false
		capacityStopApply(t, g, owner, d, fmt.Sprintf("full-stop-%03d", i))
		capacityStopAssertClosed(t, d.Listen)
	}
	if len(g.state.Snapshots) != 256 || g.state.Version != 256 || g.state.AppliedVersion != 256 || len(g.state.Jobs) != 128 || len(g.state.Audit) != 128 || len(g.state.Keys) != 128 || len(g.forwards) != 0 {
		t.Fatal("full reserve did not finish honestly")
	}
	retained, _ := json.Marshal(g.state.Snapshots[:128])
	if !bytes.Equal(original, retained) {
		t.Fatal("full reserve changed ordinary history")
	}
	if _, err = g.Preview(owner, s.Services[0]); err == nil {
		t.Fatal("exhausted reserve admitted activation")
	}
	g.Close()
	restored, err := Open(path)
	if err != nil {
		t.Fatal("full reserve restart", err)
	}
	defer restored.Close()
	if len(restored.state.Snapshots) != 256 || len(restored.forwards) != 0 {
		t.Fatal("full history not durable")
	}
}
