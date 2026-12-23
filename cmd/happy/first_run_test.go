package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/firstrun"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
)

const firstRunPassword = "violet lantern river stone"

type firstRunEnrollmentCall struct{ Storage, Username, Password string }

func firstRunFixture(t *testing.T) (data, policyPath, code string) {
	t.Helper()
	data = filepath.Join(t.TempDir(), "happy")
	if e := os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicyDocument()
	if e != nil {
		t.Fatal(e)
	}
	policyPath = filepath.Join(data, "password-policy.json")
	if e = os.WriteFile(policyPath, policy, 0600); e != nil {
		t.Fatal(e)
	}
	code, e = firstrun.NewCode()
	if e != nil {
		t.Fatal(e)
	}
	if e = firstrun.Store(data, code); e != nil {
		t.Fatal(e)
	}
	return data, policyPath, code
}

// Only the library enrollment is replaced: it needs a real separate mount and
// is exercised by the Docker Engine acceptance script. A non-nil refusal is
// returned once, then cleared.
func stubFirstRunEnrollment(t *testing.T, refusal *error) *[]firstRunEnrollmentCall {
	t.Helper()
	calls := &[]firstRunEnrollmentCall{}
	previous := firstRunEnrollment
	firstRunEnrollment = func(_ context.Context, _, _, storage, username, password string) error {
		*calls = append(*calls, firstRunEnrollmentCall{storage, username, password})
		if refusal != nil && *refusal != nil {
			e := *refusal
			*refusal = nil
			return e
		}
		return nil
	}
	t.Cleanup(func() { firstRunEnrollment = previous })
	return calls
}

func firstRunAccount(t *testing.T, data, policyPath, username, password string) (mode string, owner bool) {
	t.Helper()
	g, e := openGatewayWithPolicyCheck(filepath.Join(data, "state.json"), policyPath, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	mode = g.AuthenticationMode()
	p, e := g.AuthenticateIdentity(username, password, core.NewID())
	return mode, e == nil && p.Role == "owner"
}

func firstRunClaim(ticket string) server.FirstRunClaim {
	return server.FirstRunClaim{Ticket: ticket, Username: "alice", DisplayName: "Alice", Password: firstRunPassword, Confirm: firstRunPassword}
}

func TestFirstRunPendingOnlyWhileTheSetupCodeExists(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	if pending, e := firstRunPending(data, policyPath); !pending || e != nil {
		t.Fatal("fresh instance not pending", pending, e)
	}
	if e := firstrun.Remove(data); e != nil {
		t.Fatal(e)
	}
	if pending, e := firstRunPending(data, policyPath); pending || e != nil {
		t.Fatal("instance without a setup code is pending", pending, e)
	}
	// A ticket that is not private refuses to start instead of silently
	// falling back to the terminal enrollment flow.
	ticket := filepath.Join(data, firstrun.TicketName)
	if e := os.WriteFile(ticket, []byte(code+"\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if pending, e := firstRunPending(data, policyPath); pending || e == nil || e.Error() != "first_run_ticket_unavailable" {
		t.Fatal("public ticket accepted", pending, e)
	}
	if e := os.Chmod(ticket, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(policyPath); e != nil {
		t.Fatal(e)
	}
	if pending, e := firstRunPending(data, policyPath); pending || e == nil {
		t.Fatal("missing policy accepted", pending, e)
	}
}

func TestFirstRunClaimRefusesTheWrongCodeWithoutCreatingAnOwner(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	calls := stubFirstRunEnrollment(t, nil)
	plain := strings.ReplaceAll(code, "-", "")
	for _, ticket := range []string{"", "short", plain + "A", strings.Repeat("A", 32)} {
		if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", firstRunClaim(ticket)); e == nil || e.Error() != "first_run_ticket_invalid" {
			t.Fatalf("ticket %q: %v", ticket, e)
		}
	}
	mismatch := firstRunClaim(plain)
	mismatch.Confirm += "x"
	if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", mismatch); e == nil || e.Error() != "invalid_input" {
		t.Fatal("mismatched confirmation", e)
	}
	if len(*calls) != 0 {
		t.Fatal("refused claims reached the enrollment", *calls)
	}
	if mode, owner := firstRunAccount(t, data, policyPath, "alice", firstRunPassword); mode != "bootstrap-token" || owner {
		t.Fatal("a refused claim created an owner", mode)
	}
	if stored, e := firstrun.Load(data); e != nil || stored != code {
		t.Fatal("setup code changed", stored, e)
	}
}

func TestFirstRunClaimReportsRejectedInputAndKeepsSetupOpen(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	calls := stubFirstRunEnrollment(t, nil)
	plain := strings.ReplaceAll(code, "-", "")
	for _, r := range []struct {
		patch func(*server.FirstRunClaim)
		code  string
	}{
		{func(c *server.FirstRunClaim) { c.Password, c.Confirm = "short", "short" }, "password_invalid"},
		{func(c *server.FirstRunClaim) { c.Password, c.Confirm = "PasswordPassword1", "PasswordPassword1" }, "password_blocked"},
		{func(c *server.FirstRunClaim) { c.Username = "Alice" }, "identity_invalid"},
		{func(c *server.FirstRunClaim) { c.DisplayName = "   " }, "identity_invalid"},
	} {
		claim := firstRunClaim(plain)
		r.patch(&claim)
		if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", claim); e == nil || e.Error() != r.code {
			t.Fatalf("%s: %v", r.code, e)
		}
	}
	if len(*calls) != 0 {
		t.Fatal("rejected claims reached the enrollment", *calls)
	}
	if mode, owner := firstRunAccount(t, data, policyPath, "alice", firstRunPassword); mode != "bootstrap-token" || owner {
		t.Fatal("a rejected claim created an owner", mode)
	}
	if pending, e := firstRunPending(data, policyPath); !pending || e != nil {
		t.Fatal("setup closed after rejected input", pending, e)
	}
}

func TestFirstRunClaimCreatesTheOwnerEnrollsTheLibraryAndDiscardsTheCode(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	calls := stubFirstRunEnrollment(t, nil)
	if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", firstRunClaim(strings.ReplaceAll(code, "-", ""))); e != nil {
		t.Fatal(e)
	}
	if *calls == nil || len(*calls) != 1 || (*calls)[0] != (firstRunEnrollmentCall{Storage: "/var/lib/happy-storage", Username: "alice", Password: firstRunPassword}) {
		t.Fatalf("enrollment calls %+v", *calls)
	}
	if mode, owner := firstRunAccount(t, data, policyPath, "alice", firstRunPassword); mode != "local-account" || !owner {
		t.Fatal("owner not created", mode)
	}
	if mode, owner := firstRunAccount(t, data, policyPath, "alice", firstRunPassword+"x"); owner {
		t.Fatal("another password signed in", mode)
	}
	if stored, e := firstrun.Load(data); e != nil || stored != "" {
		t.Fatal("setup code kept after enrollment", stored, e)
	}
	if pending, e := firstRunPending(data, policyPath); pending || e != nil {
		t.Fatal("finished setup is still pending", pending, e)
	}
	entries, e := os.ReadDir(data)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), "owner") {
			t.Fatal("owner input left behind", entry.Name())
		}
	}
}

func TestFirstRunClaimResumesAfterAFailedLibraryEnrollment(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	refusal := errors.New("folders_media_mount_unavailable")
	calls := stubFirstRunEnrollment(t, &refusal)
	plain := strings.ReplaceAll(code, "-", "")
	if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", firstRunClaim(plain)); e == nil || e.Error() != "folders_enrollment_unavailable" {
		t.Fatal("failed enrollment not reported", e)
	}
	if mode, owner := firstRunAccount(t, data, policyPath, "alice", firstRunPassword); mode != "local-account" || !owner {
		t.Fatal("owner missing after failed enrollment", mode)
	}
	if pending, e := firstRunPending(data, policyPath); !pending || e != nil {
		t.Fatal("setup closed before the library exists", pending, e)
	}
	// The mount is fixed; the same account finishes the interrupted setup.
	if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", firstRunClaim(plain)); e != nil {
		t.Fatal("resume", e)
	}
	if len(*calls) != 2 {
		t.Fatalf("enrollment calls %+v", *calls)
	}
	if stored, e := firstrun.Load(data); e != nil || stored != "" {
		t.Fatal("setup code kept after resume", stored, e)
	}
}

func TestFirstRunClaimExplainsEnrollmentFailuresWithStableCodes(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	plain := strings.ReplaceAll(code, "-", "")
	refusal := errors.New("")
	calls := stubFirstRunEnrollment(t, &refusal)
	for _, r := range []struct{ failure, reported string }{
		{"folders_media_mount_unavailable", "folders_enrollment_unavailable"},
		{"folders_enrollment_existing_or_incomplete", "folders_enrollment_unavailable"},
		{"folders_enrollment_incomplete", "folders_enrollment_unavailable"},
		{"folders_owner_required", "first_run_owner_exists"},
		{"folders_owner_input_invalid", "first_run_unavailable"},
		{"open /var/lib/happy-storage/x: permission denied", "first_run_unavailable"},
	} {
		refusal = errors.New(r.failure)
		if e := claimFirstRun(context.Background(), data, policyPath, "/var/lib/happy-storage", firstRunClaim(plain)); e == nil || e.Error() != r.reported {
			t.Fatalf("%s reported as %v", r.failure, e)
		}
	}
	if len(*calls) != 6 {
		t.Fatalf("enrollment calls %+v", *calls)
	}
	if stored, e := firstrun.Load(data); e != nil || stored != code {
		t.Fatal("setup code discarded before the library exists", stored, e)
	}
}

// firstRunClient trusts only the fixture CA, exactly like the container probe.
func firstRunClient(t *testing.T, address, origin, caPath string) *http.Client {
	t.Helper()
	transport, e := localManagementProbeTransport(address, origin, caPath)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func firstRunGet(t *testing.T, client *http.Client, origin, path string) (int, string) {
	t.Helper()
	res, e := client.Get(origin + path)
	if e != nil {
		return 0, e.Error()
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, string(raw)
}

func firstRunPost(t *testing.T, client *http.Client, origin, path, body string) (int, string) {
	t.Helper()
	r, e := http.NewRequest("POST", origin+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	res, e := client.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, string(raw)
}

// waitFirstRunSetup polls until the setup endpoint answers or the deadline passes.
func waitFirstRunSetup(t *testing.T, client *http.Client, origin string) (int, string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		status, body := firstRunGet(t, client, origin, "/health/ready")
		if status != 0 {
			return status, body
		}
	}
	return 0, "setup endpoint never answered"
}

func freeFirstRunPort(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func TestFirstRunServerServesSetupModeAndStopsAfterTheClaim(t *testing.T) {
	data, policyPath, code := firstRunFixture(t)
	calls := stubFirstRunEnrollment(t, nil)
	port := freeFirstRunPort(t)
	address, origin := "127.0.0.1:"+port, "https://localhost:"+port
	bundle, caPEM, e := firstrun.GenerateManagementTLS(origin, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	tlsInput, caPath := filepath.Join(data, "management-tls.json"), filepath.Join(data, "management-ca.pem")
	if e = os.WriteFile(tlsInput, bundle, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(caPath, caPEM, 0600); e != nil {
		t.Fatal(e)
	}
	profile, e := core.LoadManagementTLS(tlsInput, origin)
	if e != nil {
		t.Fatal(e)
	}
	defer profile.Close()
	raw, e := net.Listen("tcp4", address)
	if e != nil {
		t.Fatal(e)
	}
	listener := tls.NewListener(raw, profile.TLSConfig())
	var logs bytes.Buffer
	logger := func(format string, args ...any) { fmt.Fprintf(&logs, format+"\n", args...) }
	served := make(chan error, 1)
	go func() {
		served <- serveFirstRun(context.Background(), listener, data, policyPath, "/var/lib/happy-storage", origin, fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>setup</title>")}}, logger)
	}()
	client := firstRunClient(t, address, origin, caPath)
	if status, body := waitFirstRunSetup(t, client, origin); status != 200 || body != `{"status":"setup"}`+"\n" {
		t.Fatal("setup readiness", status, body)
	}
	if status, body := firstRunGet(t, client, origin, "/api/auth/mode"); status != 200 || body != `{"kind":"first-run"}`+"\n" {
		t.Fatal("setup mode", status, body)
	}
	if status, body := firstRunGet(t, client, origin, "/"); status != 200 || !strings.Contains(body, "<title>setup</title>") {
		t.Fatal("setup page", status, body)
	}
	if status, body := firstRunGet(t, client, origin, "/api/state"); status != 404 {
		t.Fatal("management route open during setup", status, body)
	}
	if status, body := firstRunPost(t, client, origin, "/api/setup/claim", `{"ticket":"`+strings.Repeat("A", 32)+`","username":"alice","displayName":"Alice","password":"`+firstRunPassword+`","confirm":"`+firstRunPassword+`"}`); status != 409 || !strings.Contains(body, "first_run_ticket_invalid") {
		t.Fatal("wrong code", status, body)
	}
	select {
	case e := <-served:
		t.Fatal("setup stopped after a refused claim", e)
	case <-time.After(200 * time.Millisecond):
	}
	if status, body := firstRunPost(t, client, origin, "/api/setup/claim", `{"ticket":"`+strings.ReplaceAll(code, "-", "")+`","username":"alice","displayName":"Alice","password":"`+firstRunPassword+`","confirm":"`+firstRunPassword+`"}`); status != 200 || body != `{"status":"enrolled"}`+"\n" {
		t.Fatal("claim", status, body)
	}
	select {
	case e := <-served:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("setup kept running after the claim")
	}
	if len(*calls) != 1 {
		t.Fatalf("enrollment calls %+v", *calls)
	}
	shown := logs.String()
	for _, line := range []string{origin, code} {
		if !strings.Contains(shown, line) {
			t.Fatalf("log lacks %q:\n%s", line, shown)
		}
	}
	if strings.Contains(shown, firstRunPassword) || strings.Contains(shown, strings.ReplaceAll(code, "-", "")+"\"") {
		t.Fatal("log exposed a secret", shown)
	}
	if stored, e := firstrun.Load(data); e != nil || stored != "" {
		t.Fatal("setup code kept", stored, e)
	}
}

func TestFirstRunServerStopsOnSignalWithoutAnOwner(t *testing.T) {
	data, policyPath, _ := firstRunFixture(t)
	stubFirstRunEnrollment(t, nil)
	port := freeFirstRunPort(t)
	address, origin := "127.0.0.1:"+port, "https://localhost:"+port
	bundle, caPEM, e := firstrun.GenerateManagementTLS(origin, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	tlsInput, caPath := filepath.Join(data, "management-tls.json"), filepath.Join(data, "management-ca.pem")
	if e = os.WriteFile(tlsInput, bundle, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(caPath, caPEM, 0600); e != nil {
		t.Fatal(e)
	}
	profile, e := core.LoadManagementTLS(tlsInput, origin)
	if e != nil {
		t.Fatal(e)
	}
	defer profile.Close()
	raw, e := net.Listen("tcp4", address)
	if e != nil {
		t.Fatal(e)
	}
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- serveFirstRun(ctx, tls.NewListener(raw, profile.TLSConfig()), data, policyPath, "/var/lib/happy-storage", origin, nil, func(string, ...any) {})
	}()
	client := firstRunClient(t, address, origin, caPath)
	if status, body := waitFirstRunSetup(t, client, origin); status != 200 {
		t.Fatal("setup endpoint", status, body)
	}
	stop()
	select {
	case e := <-served:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("setup ignored the stop signal")
	}
	if pending, e := firstRunPending(data, policyPath); !pending || e != nil {
		t.Fatal("stopping discarded the setup code", pending, e)
	}
}

// The child runs the real command line with only the mount-dependent library
// enrollment replaced; it records what the claim handed over.
func TestFirstRunHelperProcess(t *testing.T) {
	if os.Getenv("HAPPY_TEST_FIRST_RUN") != "1" {
		return
	}
	sep := 0
	for i, v := range os.Args {
		if v == "--" {
			sep = i + 1
			break
		}
	}
	os.Args = append([]string{"happy"}, os.Args[sep:]...)
	flag.CommandLine = flag.NewFlagSet("happy", flag.ExitOnError)
	firstRunEnrollment = func(_ context.Context, _, _, storage, username, password string) error {
		raw, _ := json.Marshal(firstRunEnrollmentCall{storage, username, password})
		return os.WriteFile(os.Getenv("HAPPY_TEST_FIRST_RUN_RECORD"), raw, 0600)
	}
	if e := run(); e != nil {
		fmt.Fprint(os.Stderr, e.Error())
		os.Exit(17)
	}
	os.Exit(0)
}

func startFirstRunProcess(t *testing.T, dir, tlsInput, policyPath, port, origin string, record string) (*exec.Cmd, *bytes.Buffer, chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	bind := "127.0.0.1:" + port
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFirstRunHelperProcess$", "--", "--data="+dir, "--listen="+bind, "--container-bind=0.0.0.0:"+port, "--management-origin="+origin, "--management-tls-input="+tlsInput, "--password-policy="+policyPath)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_FIRST_RUN=1", "HAPPY_TEST_FIRST_RUN_RECORD="+record)
	logs := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	// done delivers the exit error once and then stays closed, so the test and
	// its cleanup can both observe the exit without blocking.
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		default:
			cmd.Process.Kill()
			<-done
		}
	})
	return cmd, logs, done
}

func TestFirstRunContainerProcessServesSetupThenExitsForRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicyDocument()
	if e != nil {
		t.Fatal(e)
	}
	policyPath := filepath.Join(dir, "password-policy.json")
	if e = os.WriteFile(policyPath, policy, 0600); e != nil {
		t.Fatal(e)
	}
	code, e := firstrun.NewCode()
	if e != nil {
		t.Fatal(e)
	}
	if e = firstrun.Store(dir, code); e != nil {
		t.Fatal(e)
	}
	tlsInput, caPath, _ := nativeManagementTLSFixture(t, dir)
	port := freeFirstRunPort(t)
	address, origin := "127.0.0.1:"+port, "https://localhost:"+port
	record := filepath.Join(t.TempDir(), "enrollment.json")
	_, logs, done := startFirstRunProcess(t, dir, tlsInput, policyPath, port, origin, record)
	client := firstRunClient(t, address, origin, caPath)
	if status, body := waitFirstRunSetup(t, client, origin); status != 200 || body != `{"status":"setup"}`+"\n" {
		t.Fatalf("setup readiness %d %q\n%s", status, body, logs)
	}
	if status, body := firstRunGet(t, client, origin, "/api/auth/mode"); status != 200 || body != `{"kind":"first-run"}`+"\n" {
		t.Fatalf("setup mode %d %q\n%s", status, body, logs)
	}
	if status, body := firstRunGet(t, client, origin, "/"); status != 200 || !strings.Contains(body, "<html") {
		t.Fatalf("setup page %d %q\n%s", status, body[:min(len(body), 200)], logs)
	}
	if status, body := firstRunPost(t, client, origin, "/api/setup/claim", `{"ticket":"`+strings.Repeat("A", 32)+`","username":"alice","displayName":"Alice","password":"`+firstRunPassword+`","confirm":"`+firstRunPassword+`"}`); status != 409 {
		t.Fatalf("wrong code accepted %d %q\n%s", status, body, logs)
	}
	select {
	case e := <-done:
		t.Fatalf("process left setup mode after a refused claim: %v\n%s", e, logs)
	case <-time.After(300 * time.Millisecond):
	}
	status, body := firstRunPost(t, client, origin, "/api/setup/claim", `{"ticket":"`+code+`","username":"alice","displayName":"Alice","password":"`+firstRunPassword+`","confirm":"`+firstRunPassword+`"}`)
	if status != 200 || body != `{"status":"enrolled"}`+"\n" {
		t.Fatalf("claim %d %q\n%s", status, body, logs)
	}
	select {
	case e := <-done:
		// Exit status 0: the restart policy brings the container back in normal mode.
		if e != nil {
			t.Fatalf("process did not exit cleanly after the claim: %v\n%s", e, logs)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("process kept setup mode after the claim\n%s", logs)
	}
	var handed firstRunEnrollmentCall
	raw, e := os.ReadFile(record)
	if u := json.Unmarshal(raw, &handed); e != nil || u != nil || handed != (firstRunEnrollmentCall{Storage: "/var/lib/happy-storage", Username: "alice", Password: firstRunPassword}) {
		t.Fatalf("enrollment handover %+v %v %v %q", handed, e, u, raw)
	}
	if stored, e := firstrun.Load(dir); e != nil || stored != "" {
		t.Fatal("setup code kept after the claim", stored, e)
	}
	if !strings.Contains(logs.String(), code) {
		t.Fatalf("log lacks the setup code:\n%s", logs)
	}
	if strings.Contains(logs.String(), firstRunPassword) {
		t.Fatal("log exposed the password", logs)
	}
}

func TestContainerStartWithoutASetupCodeNeverEntersSetup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-state")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.BuiltinPolicyDocument()
	if e != nil {
		t.Fatal(e)
	}
	policyPath := filepath.Join(dir, "password-policy.json")
	if e = os.WriteFile(policyPath, policy, 0600); e != nil {
		t.Fatal(e)
	}
	tlsInput, caPath, _ := nativeManagementTLSFixture(t, dir)
	port := freeFirstRunPort(t)
	address, origin := "127.0.0.1:"+port, "https://localhost:"+port
	record := filepath.Join(t.TempDir(), "enrollment.json")
	_, logs, done := startFirstRunProcess(t, dir, tlsInput, policyPath, port, origin, record)
	client := firstRunClient(t, address, origin, caPath)
	deadline := time.Now().Add(30 * time.Second)
	mode := ""
	for time.Now().Before(deadline) && mode != "bootstrap-token" {
		if status, body := firstRunGet(t, client, origin, "/api/auth/mode"); status == 200 {
			mode = strings.TrimSpace(body)
			if mode == `{"kind":"bootstrap-token"}` {
				mode = "bootstrap-token"
				break
			}
			t.Fatalf("unexpected mode %q\n%s", body, logs)
		}
		select {
		case e := <-done:
			t.Fatalf("process exited %v\n%s", e, logs)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if mode != "bootstrap-token" {
		t.Fatalf("normal mode not reached\n%s", logs)
	}
	// Normal mode has no setup route: an anonymous claim is refused by the
	// sign-in gate like every other non-public API path, and nothing changes.
	if status, body := firstRunPost(t, client, origin, "/api/setup/claim", `{}`); status != 401 || strings.TrimSpace(body) != `{"code":"unauthorized"}` {
		t.Fatalf("claim request in normal mode %d %q", status, body)
	}
	if status, body := firstRunGet(t, client, origin, "/api/auth/mode"); status != 200 || strings.TrimSpace(body) != `{"kind":"bootstrap-token"}` {
		t.Fatalf("mode after the refused claim %d %q", status, body)
	}
	if _, e := os.Stat(record); !os.IsNotExist(e) {
		t.Fatal("enrollment record exists")
	}
}
