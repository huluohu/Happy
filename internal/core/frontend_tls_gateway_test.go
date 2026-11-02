package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFrontendTLSApprovedActualGatewayAndRestartLocked(t *testing.T) {
	g, p, _ := accessGateway(t)
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "server-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "public-cert"); e != nil {
		t.Fatal(e)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.Header.Get("X-Forwarded-Proto")) }))
	defer upstream.Close()
	listen := freeAddress(t)
	_, port, _ := net.SplitHostPort(listen)
	s := Spec{Kind: "http", Name: "alpha", Listen: listen, Target: strings.TrimPrefix(upstream.URL, "http://"), Enabled: true, HTTPHost: net.JoinHostPort("business.test", port), HTTPForwardHeaders: "socket-v1"}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "initial-http"); e != nil {
		t.Fatal(e)
	}
	state, _ := g.Snapshot(p)
	material, e := g.StageFrontendTLSMaterial(p, "server-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	draft := FrontendTLSDraft{Listen: listen, Certificate: "server-cert", MaterialID: material.ID, Enabled: true, Version: state.Version}
	review, e := g.PreviewFrontendTLS(p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, review.ID, "wrong-generic"); e == nil {
		t.Fatal("generic executor accepted listener transition")
	}
	job, e := g.ExecuteFrontendTLS(p, review.ID, "activate-tls")
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", listen)
	}}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, e := client.Get("https://" + s.HTTPHost + "/")
	if e != nil {
		t.Fatal("gateway TLS listener unavailable", e)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != "https" {
		t.Fatal(response.Status, string(body))
	}
	replay, e := g.ExecuteFrontendTLS(p, review.ID, "activate-tls")
	if e != nil || replay.ID != job.ID {
		t.Fatal(replay, e)
	}
	if _, e = g.ExecuteFrontendTLS(p, review.ID, "other-key"); e == nil {
		t.Fatal("approval reused")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "after-tls-restart")
	if e != nil {
		t.Fatal("schema identity lost", e)
	}
	tlsState, e := reopened.ReadFrontendTLS(fresh)
	if e != nil || len(tlsState.Items) != 1 || tlsState.Items[0].Status != "locked" {
		t.Fatal(tlsState, e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if report := inspectRecoveryState(raw); report.Format == "invalid" {
		t.Fatal("valid encrypted-listener state misclassified for recovery", report)
	}
	change, e := reopened.PreviewAccountChange(fresh, AccountDraft{Operation: "profile", DisplayName: "Synthetic TLS owner"}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.ExecuteAccountChange(fresh, change.ID, "profile-with-tls"); e != nil {
		t.Fatal(e)
	}
	persisted, e := load(path)
	if e != nil || persisted.Schema != 4 || len(persisted.TLSListeners) != 1 {
		t.Fatal("identity write dropped TLS enforcement", persisted.Schema, e)
	}
	if c, e := net.DialTimeout("tcp", listen, 200*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("restart silently served without material")
	}
}

func frontendConfiguredGateway(t *testing.T) (*Gateway, Principal, Spec, []byte, []byte) {
	t.Helper()
	g, p, _ := accessGateway(t)
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "server-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "seed-public"); e != nil {
		t.Fatal(e)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "owned-upstream") }))
	t.Cleanup(up.Close)
	listen := freeAddress(t)
	_, port, _ := net.SplitHostPort(listen)
	s := Spec{Kind: "http", Name: "alpha", Listen: listen, Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPHost: net.JoinHostPort("business.test", port)}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "seed-http"); e != nil {
		t.Fatal(e)
	}
	return g, p, s, cert, key
}
func frontendApprove(t *testing.T, g *Gateway, p Principal, s Spec, key []byte) Job {
	t.Helper()
	state, _ := g.Snapshot(p)
	m, e := g.StageFrontendTLSMaterial(p, "server-cert", state.Version, key)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", MaterialID: m.ID, Enabled: true, Version: state.Version})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteFrontendTLS(p, plan.ID, NewID())
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	return job
}
func TestFrontendTLSStopDoesNotRequireAvailableCertificate(t *testing.T) {
	g, p, s, cert, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	cp, e := g.PreviewPublicCertificate(p, "server-cert", string(cert), false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "disable-public-cert"); e != nil {
		t.Fatal(e)
	}
	if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("disabled certificate retained live TLS listener")
	}
	state, _ := g.Snapshot(p)
	stop, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", Enabled: false, Version: state.Version})
	if e != nil {
		t.Fatal("cannot safely stop after certificate unavailable", e)
	}
	if job, e := g.ExecuteFrontendTLS(p, stop.ID, "stop-without-cert"); e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	if c, e := net.DialTimeout("tcp", s.Listen, 100*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("stop retained listener")
	}
}

func TestFrontendTLSServiceEditsCannotLoseEncryptionOnPortMove(t *testing.T) {
	g, p, s, _, key := frontendConfiguredGateway(t)
	frontendApprove(t, g, p, s, key)
	s.Enabled = false
	stop, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if stop.After.FrontendProtocol != "https" {
		t.Fatal("service edit dropped protected frontend protocol")
	}
	if _, e = g.Execute(p, stop.ID, "stop-before-move"); e != nil {
		t.Fatal(e)
	}
	moved := stop.After
	moved.Listen = freeAddress(t)
	_, port, _ := net.SplitHostPort(moved.Listen)
	moved.HTTPHost = net.JoinHostPort("business.test", port)
	moved.Enabled = true
	if _, e = g.Preview(p, moved); e == nil {
		t.Fatal("encrypted service can move into implicit plaintext listener")
	}
}

type frontendClockWriter struct {
	g         *Gateway
	delegate  stateWriter
	calls, at int
	future    time.Time
}

func (w *frontendClockWriter) Save(s diskState) error {
	w.calls++
	e := w.delegate.Save(s)
	if e == nil && w.calls == w.at {
		w.g.now = func() time.Time { return w.future }
	}
	return e
}
func TestFrontendTLSExpiryIsRecheckedAfterDurableIntent(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p, s, _, key := frontendConfiguredGateway(t)
			frontendApprove(t, g, p, s, key)
			before, _ := g.frontendPolicyLocked(s.Listen)
			state, _ := g.Snapshot(p)
			plan, e := g.PreviewFrontendTLS(p, FrontendTLSDraft{Listen: s.Listen, Certificate: "server-cert", Enabled: true, Version: state.Version})
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &frontendClockWriter{g: g, delegate: g.writer, at: at, future: time.Now().Add(3 * time.Minute)}
			job, e := g.ExecuteFrontendTLS(p, plan.ID, "expire-during-io")
			if e == nil && job.Status == "succeeded" {
				t.Fatal("expired approval published TLS configuration")
			}
			after, _ := g.frontendPolicyLocked(s.Listen)
			if after.Revision != before.Revision {
				t.Fatal("expired approval replaced confirmed policy")
			}
		})
	}
}
