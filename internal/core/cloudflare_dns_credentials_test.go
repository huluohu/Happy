package core

import (
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/ddnscloudflare"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const dnsSyntheticToken = "synthetic-cloudflare-private-token"

var dnsSyntheticZone = strings.Repeat("a", 32)

func dnsCredentialDocument(ref, zone, token string) string {
	b, _ := json.Marshal(map[string]any{"version": "cloudflare-token-v1", "credentials": []any{map[string]string{"ref": ref, "zoneId": zone, "token": token}}})
	return string(b)
}
func dnsPrivateFile(t *testing.T, raw string) string {
	t.Helper()
	p := filepath.Join(localPrivateDir(t), "cloudflare-private.json")
	if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestCloudflareDNSCredentialsSnapshot(t *testing.T) {
	path := dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken))
	c, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		t.Fatal("valid owner-private snapshot rejected", e)
	}
	defer c.Close()
	client, inc, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil || client == nil || len(inc) != 48 || strings.Trim(inc, "0123456789abcdef") != "" {
		t.Fatal("missing client/incarnation")
	}
	refs := c.cloudflareDNSCredentialRefs()
	if len(refs) != 1 || refs[0] != (CloudflareDNSCredentialRef{"home-dns", dnsSyntheticZone}) {
		t.Fatal("wrong refs")
	}
	refs[0].Ref = "changed"
	if c.cloudflareDNSCredentialRefs()[0].Ref != "home-dns" {
		t.Fatal("mutable projection")
	}
	if e := os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	again, inc2, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil || again != client || inc2 != inc {
		t.Fatal("snapshot reread or unstable")
	}
	copyValue := *c
	c.Close()
	c.Close()
	if _, _, e := copyValue.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone); e == nil {
		t.Fatal("copy bypassed Close")
	}
	if len(copyValue.cloudflareDNSCredentialRefs()) != 0 {
		t.Fatal("closed refs retained")
	}
}
func TestCloudflareDNSCredentialsStrictDocument(t *testing.T) {
	good := dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)
	entry := `{"ref":"home-dns","zoneId":"` + dnsSyntheticZone + `","token":"` + dnsSyntheticToken + `"}`
	bad := []string{"null", "{}", good + "{}", strings.Replace(good, `"version"`, `"Version"`, 1),
		strings.Replace(good, `"version":`, `"version":null,"version":`, 1),
		strings.Replace(good, `"credentials":[`, `"credentials":[null,`, 1),
		`{"version":"cloudflare-token-v1","credentials":null}`,
		`{"version":"cloudflare-token-v1","credentials":[]}`,
		`{"version":"cloudflare-token-v1","credentials":[` + entry + "," + entry + "]}",
		strings.Replace(good, `"ref":"home-dns"`, `"ref":"home-dns","\u0072ef":"home-dns"`, 1),
		strings.Replace(good, `"token":"`+dnsSyntheticToken+`"`, `"token":null`, 1),
		strings.Replace(good, `"token":"`+dnsSyntheticToken+`"`, `"token":"\ud800"`, 1),
		strings.Replace(good, `"ref":"home-dns"`, `"ref":9`, 1),
		strings.TrimSuffix(good, "}") + `,"unknown":true}`,
		strings.Replace(good, `"ref":"home-dns"`, `"ref":"home-dns","extra":1`, 1),
		good + string([]byte{255}), strings.Repeat(" ", 80*1024+1),
	}
	for _, ref := range []string{"", "Home", "a_b", "-home", strings.Repeat("a", 33), "中文"} {
		bad = append(bad, dnsCredentialDocument(ref, dnsSyntheticZone, dnsSyntheticToken))
	}
	for _, zone := range []string{"", strings.Repeat("A", 32), "../" + strings.Repeat("a", 29)} {
		bad = append(bad, dnsCredentialDocument("home", zone, dnsSyntheticToken))
	}
	for _, token := range []string{"", "secret token", "a\r\nb", strings.Repeat("x", 4097), "密钥"} {
		bad = append(bad, dnsCredentialDocument("home", dnsSyntheticZone, token))
	}
	entries := []string{}
	for i := 0; i < 17; i++ {
		entries = append(entries, strings.Replace(entry, "home-dns", fmt.Sprintf("ref-%d", i), 1))
	}
	bad = append(bad, `{"version":"cloudflare-token-v1","credentials":[`+strings.Join(entries, ",")+"]}")
	for i, raw := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			p := dnsPrivateFile(t, raw)
			c, e := LoadCloudflareDNSCredentials(p)
			if e == nil {
				c.Close()
				t.Fatal("invalid document admitted")
			}
			if strings.Contains(e.Error(), dnsSyntheticToken) || strings.Contains(e.Error(), p) {
				t.Fatal("error leaked private input")
			}
		})
	}
}
func TestCloudflareDNSCredentialsCustody(t *testing.T) {
	raw := dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)
	for _, mode := range []string{"public-file", "public-parent", "symlink", "hardlink", "missing"} {
		t.Run(mode, func(t *testing.T) {
			p := dnsPrivateFile(t, raw)
			var e error
			switch mode {
			case "public-file":
				e = os.Chmod(p, 0644)
			case "public-parent":
				e = os.Chmod(filepath.Dir(p), 0755)
			case "symlink":
				q := p + ".link"
				e = os.Symlink(p, q)
				p = q
			case "hardlink":
				q := p + ".link"
				e = os.Link(p, q)
				p = q
			case "missing":
				p += ".missing"
			}
			if e != nil {
				t.Fatal(e)
			}
			c, e := LoadCloudflareDNSCredentials(p)
			if e == nil {
				c.Close()
				t.Fatal("unsafe custody admitted")
			}
		})
	}
}
func TestCloudflareDNSCredentialsOutputAndLifecycle(t *testing.T) {
	path := dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken))
	c, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	other, e := LoadCloudflareDNSCredentials(path)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	_, one, _ := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	_, two, _ := other.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if one == two {
		t.Fatal("incarnation reused")
	}
	for _, v := range []any{c, *c, []CloudflareDNSCredentials{*c}, struct{ C CloudflareDNSCredentials }{*c}, map[string]CloudflareDNSCredentials{"c": *c}} {
		for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
			s := fmt.Sprintf(f, v)
			if strings.Contains(s, dnsSyntheticToken) || strings.Contains(s, path) || strings.Contains(s, one) {
				t.Fatal("format leak")
			}
		}
		b, e := json.Marshal(v)
		if e != nil || strings.Contains(string(b), dnsSyntheticToken) || strings.Contains(string(b), path) || strings.Contains(string(b), one) {
			t.Fatal("JSON leak")
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		ctx       context.Context
		ref, zone string
	}{{nil, "home-dns", dnsSyntheticZone}, {cancelled, "home-dns", dnsSyntheticZone}, {context.Background(), "missing", dnsSyntheticZone}, {context.Background(), "home-dns", strings.Repeat("b", 32)}} {
		client, inc, e := c.resolveCloudflareDNSCredential(tc.ctx, tc.ref, tc.zone)
		if e == nil || client != nil || inc != "" {
			t.Fatal("invalid resolution")
		}
	}
	var nilC *CloudflareDNSCredentials
	for _, x := range []*CloudflareDNSCredentials{nilC, {}} {
		x.Close()
		if len(x.cloudflareDNSCredentialRefs()) != 0 {
			t.Fatal("empty refs")
		}
		if _, _, e := x.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone); e == nil {
			t.Fatal("unsealed accepted")
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _, _ = c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
				_ = c.cloudflareDNSCredentialRefs()
			}
		}()
	}
	c.Close()
	wg.Wait()
}

func TestCloudflareDNSCredentialsBoundsAndWaitCancellation(t *testing.T) {
	entries := []map[string]string{}
	for i := 15; i >= 0; i-- {
		entries = append(entries, map[string]string{"ref": fmt.Sprintf("z-%02d", i), "zoneId": dnsSyntheticZone, "token": strings.Repeat("x", 4096)})
	}
	entries[0]["ref"] = strings.Repeat("z", 32)
	raw, _ := json.Marshal(map[string]any{"version": "cloudflare-token-v1", "credentials": entries})
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, string(raw)))
	if e != nil {
		t.Fatal("maximum count/token/ref rejected", e)
	}
	defer c.Close()
	refs := c.cloudflareDNSCredentialRefs()
	if len(refs) != 16 {
		t.Fatal("wrong maximum count")
	}
	for i := 1; i < len(refs); i++ {
		if refs[i-1].Ref >= refs[i].Ref {
			t.Fatal("unstable public order")
		}
	}
	// Once waiting for shared state, cancellation must still be checked before
	// returning authority. No network is attempted by any custody operation.
	c.state.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, _, e := c.resolveCloudflareDNSCredential(ctx, refs[0].Ref, dnsSyntheticZone); done <- e }()
	cancel()
	c.state.mu.Unlock()
	if e := <-done; e == nil {
		t.Fatal("cancelled resolution returned authority")
	}
	var nilC *CloudflareDNSCredentials
	for _, v := range []any{nilC, struct{ private CloudflareDNSCredentials }{*c}} {
		for _, f := range []string{"%v", "%+v", "%#v"} {
			s := fmt.Sprintf(f, v)
			if strings.Contains(s, strings.Repeat("x", 4096)) || strings.Contains(s, "PANIC=") {
				t.Fatal("nested/nil secret formatting")
			}
		}
	}
}

func TestCloudflareDNSCredentialsBorrowedCloseGate(t *testing.T) {
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	borrowed, _, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil {
		t.Fatal(e)
	}
	c.Close()
	// Safe probe: pre-cancel and invalid record ensure the old adapter itself
	// performs zero network. Closed custody must reject BEFORE adapter admission,
	// not merely rely on this test's invalid request to avoid sending credentials.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, readErr := borrowed.Read(ctx, ddnscloudflare.Record{})
	_, writeErr := borrowed.Update(ctx, ddnscloudflare.Record{}, "")
	for _, e := range []error{readErr, writeErr} {
		if e == nil || e.Error() != "cloudflare_credentials_unavailable" {
			t.Errorf("closed borrow escaped custody admission: %v", e)
		}
	}
}

type dnsCustodyProbe struct {
	calls     atomic.Int32
	idle      atomic.Bool
	returned  atomic.Bool
	entered   chan struct{}
	cancelled chan struct{}
	release   chan struct{}
}

func (p *dnsCustodyProbe) Read(ctx context.Context, r ddnscloudflare.Record) (ddnscloudflare.Snapshot, error) {
	p.calls.Add(1)
	if p.entered != nil {
		close(p.entered)
		<-ctx.Done()
		close(p.cancelled)
		<-p.release
		p.returned.Store(true)
		return ddnscloudflare.Snapshot{}, ddnscloudflare.ErrRead
	}
	return ddnscloudflare.Snapshot{Record: r, Content: "192.0.2.1"}, nil
}
func (p *dnsCustodyProbe) Update(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
	if p.entered != nil {
		return p.Read(ctx, r)
	}
	p.calls.Add(1)
	return ddnscloudflare.Snapshot{Record: r, Content: content}, nil
}
func (p *dnsCustodyProbe) CloseIdleConnections() { p.idle.Store(true) }
func dnsInstallProbe(t *testing.T, c *CloudflareDNSCredentials, p *dnsCustodyProbe) {
	t.Helper()
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	entry := c.state.entries["home-dns"]
	entry.client.CloseIdleConnections()
	entry.client = p
	c.state.entries["home-dns"] = entry
}
func dnsWait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out: %s", what)
	}
}
func TestCloudflareDNSCredentialsGuardedBorrowScopeAndClose(t *testing.T) {
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	probe := &dnsCustodyProbe{}
	dnsInstallProbe(t, c, probe)
	h, _, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	if e != nil {
		t.Fatal(e)
	}
	r := ddnscloudflare.Record{ZoneID: dnsSyntheticZone, RecordID: strings.Repeat("b", 32), Name: "home.example", Type: "A"}
	if _, e = h.Read(context.Background(), r); e != nil {
		t.Fatal("live read refused", e)
	}
	if _, e = h.Update(context.Background(), r, "192.0.2.2"); e != nil {
		t.Fatal("live update refused", e)
	}
	wrong := r
	wrong.ZoneID = strings.Repeat("c", 32)
	if _, e = h.Read(context.Background(), wrong); e == nil {
		t.Fatal("cross-zone read")
	}
	if _, e = h.Update(context.Background(), wrong, "192.0.2.2"); e == nil {
		t.Fatal("cross-zone update")
	}
	if probe.calls.Load() != 2 {
		t.Fatal("scope denial called provider")
	}
	c.state.mu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	pending := make(chan error, 1)
	go func() { _, e := h.Update(ctx, r, "192.0.2.2"); pending <- e }()
	cancel()
	c.state.mu.Unlock()
	if e := <-pending; e == nil || probe.calls.Load() != 2 {
		t.Fatal("cancelled handle admission called provider")
	}
	copyHandle := *h
	c.Close()
	for _, v := range []*cloudflareDNSCredentialHandle{h, &copyHandle, nil, {}} {
		if _, e = v.Read(context.Background(), r); e == nil {
			t.Fatal("closed/unsealed read")
		}
		if _, e = v.Update(context.Background(), r, "192.0.2.2"); e == nil {
			t.Fatal("closed/unsealed update")
		}
	}
	if probe.calls.Load() != 2 || !probe.idle.Load() {
		t.Fatal("close failed to deny calls or close idle")
	}
	for _, v := range []any{h, *h, []cloudflareDNSCredentialHandle{*h}} {
		for _, f := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(f, v), dnsSyntheticToken) {
				t.Fatal("handle formatting leak")
			}
		}
		b, e := json.Marshal(v)
		if e != nil || strings.Contains(string(b), dnsSyntheticToken) {
			t.Fatal("handle JSON leak")
		}
	}
}
func TestCloudflareDNSCredentialsCloseCancelsAndJoins(t *testing.T) {
	for _, write := range []bool{false, true} {
		t.Run(fmt.Sprint(write), func(t *testing.T) {
			c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
			if e != nil {
				t.Fatal(e)
			}
			probe := &dnsCustodyProbe{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
			var release sync.Once
			defer func() { release.Do(func() { close(probe.release) }); c.Close() }()
			dnsInstallProbe(t, c, probe)
			h, _, _ := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
			r := ddnscloudflare.Record{ZoneID: dnsSyntheticZone, RecordID: strings.Repeat("b", 32), Name: "home.example", Type: "A"}
			callDone := make(chan struct{})
			go func() {
				if write {
					_, _ = h.Update(context.Background(), r, "192.0.2.2")
				} else {
					_, _ = h.Read(context.Background(), r)
				}
				close(callDone)
			}()
			dnsWait(t, probe.entered, "provider entered")
			closed := make(chan struct{})
			go func() { c.Close(); close(closed) }()
			dnsWait(t, probe.cancelled, "lifetime cancellation")
			select {
			case <-closed:
				t.Fatal("Close returned before active provider joined")
			default:
			}
			if probe.idle.Load() {
				t.Fatal("idle cleanup before active join")
			}
			repeated := make(chan struct{})
			go func() { c.Close(); close(repeated) }()
			// Both refs and borrows deny during draining, not only after Close returns.
			if len(c.cloudflareDNSCredentialRefs()) != 0 {
				t.Fatal("refs during Close")
			}
			if _, _, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone); e == nil {
				t.Fatal("resolve during Close")
			}
			if _, e := h.Update(context.Background(), r, "192.0.2.2"); e == nil {
				t.Fatal("write during Close")
			}
			select {
			case <-repeated:
				t.Fatal("repeated Close did not join")
			default:
			}
			release.Do(func() { close(probe.release) })
			dnsWait(t, closed, "Close joined")
			dnsWait(t, repeated, "repeated Close joined")
			dnsWait(t, callDone, "call returned")
			if !probe.returned.Load() || !probe.idle.Load() || probe.calls.Load() != 1 {
				t.Fatal("lifetime order or extra provider call")
			}
		})
	}
}

func TestCloudflareDNSCredentialsRequestCancellation(t *testing.T) {
	c, e := LoadCloudflareDNSCredentials(dnsPrivateFile(t, dnsCredentialDocument("home-dns", dnsSyntheticZone, dnsSyntheticToken)))
	if e != nil {
		t.Fatal(e)
	}
	probe := &dnsCustodyProbe{entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer func() { release.Do(func() { close(probe.release) }); c.Close() }()
	dnsInstallProbe(t, c, probe)
	h, _, _ := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { _, _ = h.Read(ctx, ddnscloudflare.Record{ZoneID: dnsSyntheticZone}); close(done) }()
	dnsWait(t, probe.entered, "request entered")
	cancel()
	dnsWait(t, probe.cancelled, "caller cancellation")
	release.Do(func() { close(probe.release) })
	dnsWait(t, done, "request returned")
	if _, _, e := c.resolveCloudflareDNSCredential(context.Background(), "home-dns", dnsSyntheticZone); e != nil {
		t.Fatal("one caller cancellation closed snapshot")
	}
}
