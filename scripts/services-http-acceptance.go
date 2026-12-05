//go:build ignore

// Disposable HTTP-only acceptance checks, excluded from product builds.
// Run only after source review, with an isolated TMPDIR and offline-built assets.
// This is not browser, enrollment, scheduler, platform or release qualification.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/server"
	"happy.local/happy/web"
)

const ownerPassword = "synthetic services acceptance owner"
const readerPassword = "synthetic services acceptance reader"
const markerText = "happy-disposable-services-http-acceptance-v1\n"

// Error output intentionally omits request bodies, response bodies, cookies,
// session stamps, credentials, identity records and private persisted state.
type client struct {
	ctx   context.Context
	base  string
	stamp string
	http  *http.Client
}

type publicState struct {
	core.State
	SessionStamp string `json:"sessionStamp"`
	CanWrite     bool   `json:"canWrite"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "services HTTP acceptance FAILED:", err)
		os.Exit(1) // run's owned-resource defers have already completed.
	}
	fmt.Println("services HTTP acceptance PASSED (HTTP contracts/assets only; no browser qualification)")
}

func check(ok bool, label string) error {
	if !ok {
		return errors.New(label)
	}
	return nil
}

func newClient(ctx context.Context, base string) *client {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, DisableKeepAlives: true, ResponseHeaderTimeout: 3 * time.Second}
	return &client{ctx: ctx, base: base, http: &http.Client{Jar: jar, Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *client) request(method, path string, body any) (int, http.Header, []byte, error) {
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			return 0, nil, nil, errors.New("request encoding failed")
		}
	}
	req, err := http.NewRequestWithContext(c.ctx, method, c.base+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, errors.New("request creation failed")
	}
	if method != "GET" && method != "HEAD" {
		req.Header.Set("Origin", c.base)
		req.Header.Set("Content-Type", "application/json")
	}
	if c.stamp != "" {
		req.Header.Set("X-Happy-Session", c.stamp)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, errors.New("bounded HTTP transport failed")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return 0, nil, nil, errors.New("bounded response read failed")
	}
	return res.StatusCode, res.Header, data, nil
}

func (c *client) call(method, path string, body any, status int, out any) error {
	actual, _, raw, err := c.request(method, path, body)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if actual != status {
		var problem struct {
			Code string `json:"code"`
		}
		code := "omitted"
		if json.Unmarshal(raw, &problem) == nil && regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`).MatchString(problem.Code) {
			code = problem.Code
		}
		return fmt.Errorf("%s %s: status %d, expected %d, code=%s (body omitted)", method, path, actual, status, code)
	}
	if out != nil && json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("%s: response decode failed", path)
	}
	return nil
}

func (c *client) state() (publicState, error) {
	var s publicState
	err := c.call("GET", "/api/state", nil, 200, &s)
	if err == nil && s.SessionStamp == "" {
		err = errors.New("state lacks session binding")
	}
	if err == nil && c.stamp != "" && c.stamp != s.SessionStamp {
		err = errors.New("session binding changed")
	}
	if err == nil {
		c.stamp = s.SessionStamp
	}
	return s, err
}

func (c *client) login(name, password string, writable bool) error {
	var mode struct {
		Kind string `json:"kind"`
	}
	if err := c.call("GET", "/api/auth/mode", nil, 200, &mode); err != nil {
		return err
	}
	if mode.Kind != "local-account" {
		return errors.New("unexpected auth mode")
	}
	if err := c.call("POST", "/api/login", map[string]string{"username": name, "password": password}, 200, nil); err != nil {
		return err
	}
	s, err := c.state()
	if err != nil {
		return err
	}
	return check(s.CanWrite == writable, "write capability mismatch")
}

func (c *client) preview(s core.Spec) (core.Plan, error) {
	var p core.Plan
	err := c.call("POST", "/api/preview", s, 200, &p)
	if err == nil && (p.ID == "" || p.Digest == "" || p.Cancelled || !time.Now().Before(p.Expires)) {
		err = errors.New("invalid returned approval identity")
	}
	if err == nil && (p.After.Name != s.Name || p.After.Listen != s.Listen || p.After.Target != s.Target || p.After.Enabled != s.Enabled || p.After.Kind != "http" || p.After.HTTPAction != "text" || !reflect.DeepEqual(p.After.HTTPText, s.HTTPText) || !reflect.DeepEqual(p.After.HTTPResponseHeaders, s.HTTPResponseHeaders)) {
		err = errors.New("preview changed requested constant representation")
	}
	return p, err
}

func (c *client) cancel(p core.Plan) error {
	var result struct {
		Status string `json:"status"`
	}
	if err := c.call("POST", "/api/cancel", map[string]string{"planId": p.ID}, 200, &result); err != nil {
		return err
	}
	return check(result.Status == "cancelled", "cancel acknowledgement mismatch")
}

func (c *client) rejected(p core.Plan, key string, status int, code string) error {
	var result struct {
		Code string `json:"code"`
	}
	err := c.call("POST", "/api/execute", map[string]any{"planId": p.ID, "key": key, "confirm": true}, status, &result)
	if err != nil {
		return err
	}
	return check(result.Code == code, "rejected execute code mismatch")
}

// Every execute is sent once. Any transport/unknown result aborts this run; no retry.
func (c *client) apply(p core.Plan, key string) (core.Job, error) {
	var j core.Job
	if err := c.call("POST", "/api/execute", map[string]any{"planId": p.ID, "key": key, "confirm": true}, 200, &j); err != nil {
		return j, err
	}
	if err := check(j.ID != "" && j.PlanID == p.ID && j.Digest == p.Digest && j.Service == p.After.Name && j.Status == "succeeded" && j.Version == p.Version+1, "execute receipt mismatch"); err != nil {
		return j, err
	}
	s, err := c.state()
	if err != nil {
		return j, err
	}
	if err = check(s.Version == j.Version && s.AppliedVersion == j.Version, "published config version mismatch"); err != nil {
		return j, err
	}
	if err = assertService(s, p.After); err != nil {
		return j, err
	}
	matches := 0
	for _, actual := range s.Jobs {
		if actual.ID == j.ID {
			matches++
			if actual.PlanID != j.PlanID || actual.Digest != j.Digest || actual.Service != j.Service || actual.Status != j.Status || actual.Version != j.Version || actual.Code != j.Code || !actual.At.Equal(j.At) {
				return j, errors.New("actual state job identity differs from execute receipt")
			}
		}
	}
	return j, check(matches == 1, "matching job absent or duplicated")
}

func assertService(s publicState, want core.Spec) error {
	matches := 0
	for _, actual := range s.Services {
		if actual.Name == want.Name {
			matches++
			if !reflect.DeepEqual(actual, want) {
				return errors.New("published full Spec differs from approved Spec")
			}
		}
	}
	if matches != 1 {
		return errors.New("published service absent or duplicated")
	}
	runtime := "stopped"
	if want.Enabled {
		runtime = "listening"
	}
	return check(s.Runtime[want.Name] == runtime, "published runtime mismatch")
}

func unchanged(a, b publicState) error {
	return check(a.Version == b.Version && a.AppliedVersion == b.AppliedVersion && reflect.DeepEqual(a.Services, b.Services) && reflect.DeepEqual(a.Jobs, b.Jobs) && reflect.DeepEqual(a.Runtime, b.Runtime), "unapproved operation changed config/jobs/runtime")
}

func unchangedNow(c *client, before publicState) error {
	after, err := c.state()
	if err != nil {
		return err
	}
	return unchanged(before, after)
}

func reserve() (net.Listener, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, errors.New("loopback reservation failed")
	}
	if l.Addr().(*net.TCPAddr).Port <= 1023 {
		l.Close()
		return nil, errors.New("ephemeral port not high")
	}
	return l, nil
}

func noListener(addr string) error {
	conn, err := net.DialTimeout("tcp4", addr, 250*time.Millisecond)
	if err == nil {
		conn.Close()
		return errors.New("unexpected listener remains; not stopped or replaced by another process")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("listener absence not proved by bounded refusal")
	}
	return nil
}

func seed(path string, options core.OpenOptions) error {
	g, err := core.OpenWithOptions(path, options)
	if err != nil {
		return fmt.Errorf("synthetic initial gateway open failed: %w", err)
	}
	g.Close()
	passwords := identity.NewPasswords(func(string) (bool, error) { return false, nil })
	owner, err := passwords.Hash(ownerPassword)
	if err != nil {
		return errors.New("synthetic owner hash failed")
	}
	book, err := identity.NewBook(identity.Account{Username: "fixture-owner", DisplayName: "Synthetic owner", Role: "owner"}, owner)
	if err != nil {
		return errors.New("synthetic book failed")
	}
	reader, err := passwords.Hash(readerPassword)
	if err != nil {
		return errors.New("synthetic reader hash failed")
	}
	book, err = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "fixture-reader", DisplayName: "Synthetic reader", Role: "viewer"}, Verifier: reader})
	if err != nil {
		return errors.New("synthetic reader seed failed")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return errors.New("synthetic state read failed")
	}
	var state map[string]json.RawMessage
	if json.Unmarshal(raw, &state) != nil {
		return errors.New("synthetic state decode failed")
	}
	state["schema"] = json.RawMessage("3")
	state["identity"], err = book.MarshalPrivate()
	if err != nil {
		return errors.New("synthetic identity encoding failed")
	}
	raw, err = json.Marshal(state)
	if err != nil {
		return errors.New("synthetic state encoding failed")
	}
	if err = os.WriteFile(path+".identity-required", []byte("happy-identity-required-v1\n"), 0600); err != nil {
		return errors.New("synthetic identity marker failed")
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		return errors.New("synthetic identity state write failed")
	}
	return nil
}

func assetsCheck(c *client, assets fs.FS) error {
	if err := c.call("GET", "/health/ready", nil, 200, nil); err != nil {
		return err
	}
	index, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		return errors.New("embedded index unavailable")
	}
	status, _, body, err := c.request("GET", "/", nil)
	if err != nil {
		return err
	}
	if status != 200 || !bytes.Equal(body, index) {
		return errors.New("served index differs from build")
	}
	paths := regexp.MustCompile(`(?:src|href)="(/assets/[^"?#]+\.(?:js|css))"`).FindAllSubmatch(index, -1)
	if len(paths) < 2 {
		return errors.New("built script/style references missing")
	}
	for _, match := range paths {
		path := string(match[1])
		want, err := fs.ReadFile(assets, strings.TrimPrefix(path, "/"))
		if err != nil {
			return errors.New("referenced embedded asset absent")
		}
		status, _, got, err := c.request("GET", path, nil)
		if err != nil {
			return err
		}
		if status != 200 || !bytes.Equal(want, got) {
			return errors.New("served asset differs from build")
		}
		fmt.Printf("asset %s sha256=%x\n", path, sha256.Sum256(got))
	}
	fmt.Printf("asset / sha256=%x\n", sha256.Sum256(index))
	return nil
}

func content(c *client, want core.Spec) error {
	for _, method := range []string{"GET", "HEAD"} {
		status, header, body, err := c.request(method, "/", nil)
		if err != nil {
			return err
		}
		if status != want.HTTPText.Status || header.Get("X-Fixture-Label") != "services-acceptance" || header.Get("Content-Length") != strconv.Itoa(len([]byte(want.HTTPText.Body))) {
			return errors.New("real service status/headers mismatch")
		}
		expected := want.HTTPText.Body
		if method == "HEAD" {
			expected = ""
		}
		if string(body) != expected {
			return errors.New("real service exact body mismatch")
		}
	}
	return nil
}

func exercise(owner, reader, racer, service *client, assets fs.FS, original, copySpec, raceSpec core.Spec, releaseOriginal func() error, retained *publicState) error {
	if err := assetsCheck(owner, assets); err != nil {
		return err
	}
	for _, login := range []struct {
		c              *client
		name, password string
		write          bool
	}{{owner, "fixture-owner", ownerPassword, true}, {reader, "fixture-reader", readerPassword, false}, {racer, "fixture-owner", ownerPassword, true}} {
		if err := login.c.login(login.name, login.password, login.write); err != nil {
			return err
		}
	}
	before, err := owner.state()
	if err != nil {
		return err
	}
	if len(before.Services) != 0 || len(before.Jobs) != 0 || before.WriteBlocked {
		return errors.New("synthetic initial state not empty/writable")
	}
	var denied struct {
		Code string `json:"code"`
	}
	if err = reader.call("POST", "/api/preview", original, 403, &denied); err != nil {
		return err
	}
	if err = check(denied.Code == "forbidden", "reader preview denial mismatch"); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	fmt.Println("PASS reader state and mutation denial")

	p, err := owner.preview(original)
	if err != nil {
		return err
	}
	if p.Before != nil {
		return errors.New("new preview has Before")
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	if err = owner.cancel(p); err != nil {
		return err
	}
	if err = owner.rejected(p, "cancelled-create", 400, "cancelled"); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	p, err = owner.preview(original)
	if err != nil {
		return err
	}
	if p.Before != nil {
		return errors.New("fresh create has Before")
	}
	if _, err = owner.apply(p, "create-disabled"); err != nil {
		return err
	}
	original = p.After
	fmt.Println("PASS disabled create preview/cancel/apply and exact job readback")

	// Copy the actual published representation, changing only name/listen/Enabled.
	copyName, copyListen := copySpec.Name, copySpec.Listen
	copySpec = original
	copySpec.Name = copyName
	copySpec.Listen = copyListen
	copySpec.Enabled = false
	p, err = owner.preview(copySpec)
	if err != nil {
		return err
	}
	if p.Before != nil {
		return errors.New("copy preview has Before")
	}
	if _, err = owner.apply(p, "copy-disabled"); err != nil {
		return err
	}
	copySpec = p.After
	current, err := owner.state()
	if err != nil {
		return err
	}
	if err = assertService(current, original); err != nil {
		return err
	}
	fmt.Println("PASS disabled copy preserves original and full public representation")

	// A second session creates a previously absent name, making retained approval stale.
	stale, err := owner.preview(original)
	if err != nil {
		return err
	}
	winner := raceSpec
	winner.HTTPText = &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "independent race winner\n"}
	p, err = racer.preview(winner)
	if err != nil {
		return err
	}
	if p.Before != nil {
		return errors.New("race winner name already exists")
	}
	if _, err = racer.apply(p, "independent-winner"); err != nil {
		return err
	}
	raceSpec = p.After
	before, err = owner.state()
	if err != nil {
		return err
	}
	// This authoritative collision is cancelled, never approved as a create.
	collision, err := owner.preview(raceSpec)
	if err != nil {
		return err
	}
	if collision.Before == nil || !reflect.DeepEqual(*collision.Before, raceSpec) {
		return errors.New("upsert Before mismatch")
	}
	if err = owner.cancel(collision); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	if err = owner.rejected(stale, "stale-original", 409, "config_conflict"); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	fmt.Println("PASS authoritative upsert cancellation and stale plan rejection")

	if err = releaseOriginal(); err != nil {
		return err
	}
	if err = noListener(original.Listen); err != nil {
		return err
	}
	enabled := original
	enabled.Enabled = true
	p, err = owner.preview(enabled)
	if err != nil {
		return err
	}
	if err = noListener(original.Listen); err != nil {
		return err
	}
	if err = owner.cancel(p); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	if err = noListener(original.Listen); err != nil {
		return err
	}
	p, err = owner.preview(enabled)
	if err != nil {
		return err
	}
	if _, err = owner.apply(p, "enable-text"); err != nil {
		return err
	}
	enabled = p.After
	if err = content(service, enabled); err != nil {
		return err
	}
	fmt.Println("PASS enable cancellation then approval and actual GET/HEAD text")

	before, err = owner.state()
	if err != nil {
		return err
	}
	disabled := enabled
	disabled.Enabled = false
	p, err = owner.preview(disabled)
	if err != nil {
		return err
	}
	if err = owner.cancel(p); err != nil {
		return err
	}
	if err = unchangedNow(owner, before); err != nil {
		return err
	}
	if err = content(service, enabled); err != nil {
		return err
	}
	p, err = owner.preview(disabled)
	if err != nil {
		return err
	}
	if _, err = owner.apply(p, "disable-text"); err != nil {
		return err
	}
	if err = noListener(original.Listen); err != nil {
		return err
	}
	current, err = owner.state()
	if err != nil {
		return err
	}
	if err = assertService(current, copySpec); err != nil {
		return err
	}
	if err = assertService(current, raceSpec); err != nil {
		return err
	}
	if err = check(len(current.Services) == 3 && len(current.Jobs) == 5, "final service/job count mismatch"); err != nil {
		return err
	}
	fmt.Println("PASS disable cancellation preserves content; approved disable stops; 3 services / 5 actual jobs")
	for _, c := range []*client{reader, racer, owner} {
		if err = c.call("POST", "/api/logout", struct{}{}, 200, nil); err != nil {
			return err
		}
		if err = c.call("GET", "/api/state", nil, 401, nil); err != nil {
			return err
		}
	}
	fmt.Println("PASS all three sessions logged out and rejected")
	*retained = current
	return nil
}

// HTTP owner stop is separate from gateway Close: no new HTTP request can race
// persisted-state reopening. The channel belongs to this exact Serve invocation.
func serveHTTP(s *http.Server, l net.Listener, done chan<- error) { done <- s.Serve(l) }

func stopHTTP(s *http.Server, l net.Listener, done <-chan error) error {
	var result error
	if s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.Shutdown(ctx)
		cancel()
		if err != nil {
			result = errors.Join(result, errors.New("management shutdown timed out"))
			s.Close()
		}
	}
	if l != nil {
		l.Close()
	}
	if done != nil {
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				result = errors.Join(result, errors.New("management Serve did not stop normally"))
			}
		case <-time.After(3 * time.Second):
			result = errors.Join(result, errors.New("management Serve still running"))
		}
	}
	return result
}

func allDisabled(s publicState) error {
	if s.WriteBlocked || len(s.Services) != 3 || len(s.Jobs) != 5 {
		return errors.New("restart precondition/state count mismatch")
	}
	for _, spec := range s.Services {
		if spec.Enabled || s.Runtime[spec.Name] != "stopped" {
			return errors.New("restart requires every saved service disabled/stopped")
		}
	}
	for _, job := range s.Jobs {
		if job.Status != "succeeded" {
			return errors.New("restart requires all jobs terminal successful")
		}
	}
	return nil
}

func persistedEqual(before, after publicState) error {
	if err := allDisabled(before); err != nil {
		return err
	}
	if err := allDisabled(after); err != nil {
		return err
	}
	if before.Schema != after.Schema || before.Version != after.Version || before.AppliedVersion != after.AppliedVersion || !reflect.DeepEqual(before.Services, after.Services) {
		return errors.New("persisted schema/config version/full Specs changed across reopen")
	}
	for i, old := range before.Jobs {
		actual := after.Jobs[i]
		// Public Actor is keyed with a new per-Gateway audit pseudonym key.
		// It is intentionally not a durable identity and must not be compared.
		old.Actor, actual.Actor = "", ""
		if !reflect.DeepEqual(old, actual) {
			return errors.New("durable job fields/order changed across reopen")
		}
	}
	return nil
}

func run() (result error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if os.Getenv("TMPDIR") == "" {
		return errors.New("explicit isolated TMPDIR required")
	}
	root, err := os.MkdirTemp("", "happy-services-http-")
	if err != nil {
		return errors.New("private fixture directory creation failed")
	}
	marker := filepath.Join(root, ".happy-test-only")
	marked := false
	var management, originalReserve, copyReserve, raceReserve net.Listener
	var g *core.Gateway
	var httpServer *http.Server
	var served chan error
	var clients []*client
	var addresses []string
	defer func() {
		for _, c := range clients {
			c.http.CloseIdleConnections()
		}
		var cleanup error
		cleanup = errors.Join(cleanup, stopHTTP(httpServer, management, served))
		if g != nil {
			g.Close()
		}
		if originalReserve != nil {
			originalReserve.Close()
		}
		if copyReserve != nil {
			copyReserve.Close()
		}
		if raceReserve != nil {
			raceReserve.Close()
		}
		for _, addr := range addresses {
			cleanup = errors.Join(cleanup, noListener(addr))
		}
		info, e := os.Lstat(root)
		markerInfo, markerErr := os.Lstat(marker)
		raw, readErr := os.ReadFile(marker)
		if !marked || e != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || markerErr != nil || !markerInfo.Mode().IsRegular() || readErr != nil || string(raw) != markerText {
			cleanup = errors.Join(cleanup, errors.New("fixture ownership marker changed; directory retained"))
		} else if e = os.RemoveAll(root); e != nil {
			cleanup = errors.Join(cleanup, errors.New("owned fixture directory cleanup failed"))
		} else if _, e = os.Lstat(root); !os.IsNotExist(e) {
			cleanup = errors.Join(cleanup, errors.New("owned fixture directory still present"))
		}
		if cleanup == nil {
			fmt.Println("PASS cleanup: owned listeners stopped, Serve joined, marked temporary state removed")
		} else {
			fmt.Println("FAIL cleanup: owned-resource verification failed")
		}
		result = errors.Join(result, cleanup)
	}()
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		return errors.New("new fixture directory not empty")
	}
	info, err := os.Stat(root)
	if err != nil || info.Mode().Perm() != 0700 {
		return errors.New("new fixture directory is not private")
	}
	if err = os.WriteFile(marker, []byte(markerText), 0600); err != nil {
		return errors.New("fixture marker creation failed")
	}
	marked = true
	management, err = reserve()
	if err != nil {
		return err
	}
	addresses = append(addresses, management.Addr().String())
	options := core.OpenOptions{ManagementPort: management.Addr().(*net.TCPAddr).Port, ManagementHost: "127.0.0.1"}
	path := filepath.Join(root, "state.json")
	// Core initialization includes empty access-log/scheduler companion stores and
	// scheduler loop. No schedules or scheduler routes are created or exercised.
	if err = seed(path, options); err != nil {
		return err
	}
	policyPath := filepath.Join(root, "password-policy.json")
	if err = os.WriteFile(policyPath, []byte(`{"version":1,"source":"project synthetic acceptance only","license":"CC0 project test data","entries":["synthetic known blocked value"]}`), 0600); err != nil {
		return errors.New("synthetic policy write failed")
	}
	options.PasswordPolicy, err = core.LoadAccountPolicy(policyPath)
	if err != nil {
		return errors.New("synthetic policy load failed")
	}
	g, err = core.OpenWithOptions(path, options)
	if err != nil {
		return fmt.Errorf("seeded synthetic gateway open failed: %w", err)
	}
	assets, err := fs.Sub(web.Assets, "dist")
	if err != nil {
		return errors.New("built asset root missing")
	}
	if _, err = fs.Stat(assets, "index.html"); err != nil {
		return errors.New("new frontend build required")
	}
	httpServer = &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: server.New(g, "unused-synthetic-bootstrap-token", management.Addr().String(), assets), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second}
	served = make(chan error, 1)
	go serveHTTP(httpServer, management, served)
	originalReserve, err = reserve()
	if err != nil {
		return err
	}
	addresses = append(addresses, originalReserve.Addr().String())
	copyReserve, err = reserve()
	if err != nil {
		return err
	}
	addresses = append(addresses, copyReserve.Addr().String())
	original := core.Spec{Name: "acceptance-original", Kind: "http", Listen: originalReserve.Addr().String(), Enabled: false, HTTPAction: "text", HTTPText: &core.HTTPTextResponse{Version: "constant-v1", Status: 200, Body: "exact synthetic 世界\n\t<& ${literal}\n"}, HTTPResponseHeaders: []core.HTTPResponseHeader{{Name: "X-Fixture-Label", Value: "services-acceptance"}}}
	copySpec := original
	copySpec.Name = "acceptance-copy"
	copySpec.Listen = copyReserve.Addr().String()
	raceReserve, err = reserve()
	if err != nil {
		return err
	}
	addresses = append(addresses, raceReserve.Addr().String())
	raceSpec := original
	raceSpec.Name = "acceptance-race"
	raceSpec.Listen = raceReserve.Addr().String()
	base := "http://" + management.Addr().String()
	owner, reader, racer, service := newClient(ctx, base), newClient(ctx, base), newClient(ctx, base), newClient(ctx, "http://"+original.Listen)
	clients = []*client{owner, reader, racer, service}
	var retained publicState
	if err = exercise(owner, reader, racer, service, assets, original, copySpec, raceSpec, func() error {
		if err := originalReserve.Close(); err != nil {
			return errors.New("original reservation release failed")
		}
		originalReserve = nil
		return nil
	}, &retained); err != nil {
		return err
	}

	// Keep one real pre-restart session solely to prove the new server rejects it.
	// It is not persisted or printed and cannot be replayed for a mutation.
	prior := newClient(ctx, base)
	clients = append(clients, prior)
	if err = prior.login("fixture-owner", ownerPassword, true); err != nil {
		return err
	}
	priorState, err := prior.state()
	if err != nil {
		return err
	}
	if err = unchanged(retained, priorState); err != nil {
		return err
	}
	if err = allDisabled(priorState); err != nil {
		return err
	}

	// Stop the first real server and gateway before reopening the same newly
	// created marked state. No reseed, state rewrite, or old fixture is used.
	oldAddress := management.Addr().String()
	stopErr := stopHTTP(httpServer, management, served)
	httpServer, management, served = nil, nil, nil
	g.Close()
	g = nil
	if stopErr != nil {
		return stopErr
	}
	if err = noListener(oldAddress); err != nil {
		return err
	}
	if err = copyReserve.Close(); err != nil {
		return errors.New("copy reservation release failed")
	}
	copyReserve = nil
	if err = raceReserve.Close(); err != nil {
		return errors.New("race reservation release failed")
	}
	raceReserve = nil
	for _, spec := range retained.Services {
		if err = noListener(spec.Listen); err != nil {
			return err
		}
	}

	management, err = reserve()
	if err != nil {
		return err
	}
	addresses = append(addresses, management.Addr().String())
	for _, spec := range retained.Services {
		if management.Addr().String() == spec.Listen {
			return errors.New("new management reservation collided with saved service port; no retry")
		}
	}
	options.ManagementPort = management.Addr().(*net.TCPAddr).Port
	g, err = core.OpenWithOptions(path, options)
	if err != nil {
		return fmt.Errorf("same-run persisted gateway reopen failed: %w", err)
	}
	httpServer = &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: server.New(g, "unused-synthetic-bootstrap-token", management.Addr().String(), assets), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second}
	served = make(chan error, 1)
	go serveHTTP(httpServer, management, served)
	reopenedBase := "http://" + management.Addr().String()
	prior.base = reopenedBase // cookie jar is host-bound, not port-bound.
	if err = prior.call("GET", "/api/state", nil, 401, nil); err != nil {
		return err
	}
	fresh := newClient(ctx, reopenedBase)
	clients = append(clients, fresh)
	if err = fresh.call("GET", "/health/ready", nil, 200, nil); err != nil {
		return err
	}
	if err = fresh.login("fixture-owner", ownerPassword, true); err != nil {
		return err
	}
	reopened, err := fresh.state()
	if err != nil {
		return err
	}
	if err = persistedEqual(retained, reopened); err != nil {
		return err
	}
	if reopened.SessionStamp == priorState.SessionStamp {
		return errors.New("reopened session stamp was not fresh")
	}
	for _, spec := range reopened.Services {
		if err = noListener(spec.Listen); err != nil {
			return err
		}
	}
	if err = fresh.call("POST", "/api/logout", struct{}{}, 200, nil); err != nil {
		return err
	}
	if err = fresh.call("GET", "/api/state", nil, 401, nil); err != nil {
		return err
	}
	fmt.Println("PASS clean HTTP/Gateway close-reopen: 3 exact disabled Specs, config versions, 5 durable jobs, no business listeners; old session rejected, fresh login/logout")
	return nil
}
