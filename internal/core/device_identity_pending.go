package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/passkey"
)

// The only public candidates are WebAuthn ceremony data. No pending response
// carries an API grant, management session, password or private key.
type DeviceRegistration struct {
	RequestID    string               `json:"requestId"`
	Registration passkey.Registration `json:"registration"`
	Expires      time.Time            `json:"expires"`
}
type DeviceProofChallenge struct {
	RequestID string            `json:"requestId"`
	Assertion passkey.Assertion `json:"assertion"`
	Expires   time.Time         `json:"expires"`
}
type DeviceRequestStatus struct {
	RequestID string    `json:"requestId"`
	State     string    `json:"state"`
	Code      string    `json:"code,omitempty"`
	KeyDigest string    `json:"keyDigest,omitempty"`
	Expires   time.Time `json:"expires"`
}
type devicePending struct {
	id, phase, browser, ceremony, binding, label, code, keyDigest string
	account                                                       identity.Account
	epoch                                                         string
	identityVersion, configVersion                                uint64
	expires                                                       time.Time
	record                                                        passkeyRecord
}

func (*devicePending) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[unprivileged private device request]")
}

type deviceIdentityRuntime struct {
	plans      map[string]*deviceApproval
	ctx        context.Context
	cancel     context.CancelFunc
	pending    map[string]*devicePending
	admittedAt time.Time
	admitted   int
}

func (*deviceIdentityRuntime) Format(s fmt.State, _ rune) {
	io.WriteString(s, "[private device authorization runtime]")
}

// ConfigureDeviceAuthorization is native startup configuration. No HTTP client
// can enable it, supply an origin, or downgrade to localhost plaintext. Existing
// Passkey verification remains the sole cryptographic implementation.
func (g *Gateway) ConfigureDeviceAuthorization() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	u, e := url.Parse(g.passkeyConfig.Origin)
	if g.closed || g.state.WriteBlocked || !supportedStateSchema(g.state.Schema) || g.passkeys == nil || g.deviceIdentity != nil || e != nil || u.Scheme != "https" {
		return fail("device_unavailable")
	}
	life, cancel := context.WithCancel(context.Background())
	g.deviceIdentity = &deviceIdentityRuntime{ctx: life, cancel: cancel, pending: map[string]*devicePending{}, plans: map[string]*deviceApproval{}}
	return nil
}
func (g *Gateway) DeviceAuthorizationOrigin() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.deviceIdentity == nil {
		return ""
	}
	return g.passkeyConfig.Origin
}
func deviceBrowserBinding(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
func (a *devicePending) matchesBrowser(browser string) bool {
	if len(browser) < 16 || len(browser) > 512 {
		return false
	}
	binding := deviceBrowserBinding(browser)
	return subtle.ConstantTimeCompare([]byte(a.browser), []byte(binding)) == 1
}
func (g *Gateway) devicePendingLiveLocked(a *devicePending) bool {
	if g.closed || g.state.WriteBlocked || !supportedStateSchema(g.state.Schema) || g.deviceIdentity == nil || g.deviceIdentity.ctx.Err() != nil || g.state.Identity == nil || !g.now().Before(a.expires) || g.state.Identity.Epoch() != a.epoch || g.state.Identity.Version() != a.identityVersion || g.state.Version != a.configVersion {
		return false
	}
	current, e := g.state.Identity.Resolve(a.account.ID, a.account.AuthVersion)
	return e == nil && current.Role == a.account.Role && current.Scoped == a.account.Scoped && sameDeviceNames(current.ServiceNames, a.account.ServiceNames)
}
func sameDeviceNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		if !set[s] {
			return false
		}
	}
	return true
}
func (g *Gateway) dropDevicePendingLocked(a *devicePending) {
	if g.passkeys != nil && a.ceremony != "" {
		g.passkeys.Cancel(a.ceremony, a.binding)
	}
	if g.deviceIdentity != nil {
		delete(g.deviceIdentity.pending, a.id)
	}
	clear(a.record.Data)
	a.record.Data = nil
	a.code = ""
}
func (g *Gateway) pruneDevicePendingLocked() {
	if g.deviceIdentity == nil {
		return
	}
	for _, a := range g.deviceIdentity.pending {
		if !g.devicePendingLiveLocked(a) {
			g.dropDevicePendingLocked(a)
		}
	}
}
func (g *Gateway) closeDeviceIdentityLocked() {
	if g.deviceIdentity == nil {
		return
	}
	g.deviceIdentity.cancel()
	for _, a := range g.deviceIdentity.plans {
		if g.accountIntents != nil {
			g.accountIntents.Drop(a.reference)
		}
	}
	clear(g.deviceIdentity.plans)
	for _, a := range g.deviceIdentity.pending {
		g.dropDevicePendingLocked(a)
	}
}
func devicePendingUser(a *devicePending) passkey.User {
	return passkey.User{ID: []byte(a.account.ID), Name: a.account.Username, DisplayName: "Happy account"}
}
func deviceRunContext(ctx context.Context, c *deviceIdentityRuntime) (context.Context, func()) {
	run, cancel := context.WithTimeout(ctx, 7*time.Second)
	stop := context.AfterFunc(c.ctx, cancel)
	return run, func() { stop(); cancel() }
}
func (g *Gateway) BeginDeviceAuthorization(ctx context.Context, username, label, browser string) (DeviceRegistration, error) {
	if ctx == nil || ctx.Err() != nil || !passkeyLabel(label) || len(browser) < 16 || len(browser) > 512 {
		return DeviceRegistration{}, fail("device_request_unavailable")
	}
	g.mu.Lock()
	if g.closed || g.state.WriteBlocked || !supportedStateSchema(g.state.Schema) || g.deviceIdentity == nil || g.state.Identity == nil {
		g.mu.Unlock()
		return DeviceRegistration{}, fail("device_unavailable")
	}
	c := g.deviceIdentity
	g.pruneDevicePendingLocked()
	now := g.now().UTC()
	if now.Sub(c.admittedAt) >= time.Minute || now.Before(c.admittedAt) {
		c.admittedAt = now
		c.admitted = 0
	}
	if c.admitted >= 32 || len(c.pending) >= 32 {
		g.mu.Unlock()
		return DeviceRegistration{}, fail("device_capacity")
	}
	c.admitted++ // Failed usernames still consume the bounded admission budget.
	var account identity.Account
	for _, a := range g.state.Identity.Accounts() {
		if a.Username == username && !a.Disabled && !a.Deleted {
			account = a
			break
		}
	}
	if account.ID == "" {
		g.mu.Unlock()
		return DeviceRegistration{}, fail("device_request_unavailable")
	}
	count := 0
	for _, a := range c.pending {
		if a.account.ID == account.ID {
			count++
		}
	}
	if count >= 4 {
		g.mu.Unlock()
		return DeviceRegistration{}, fail("device_capacity")
	}
	account.ServiceNames = append([]string{}, account.ServiceNames...)
	a := &devicePending{id: NewID(), phase: "registering", browser: deviceBrowserBinding(browser), account: account, epoch: g.state.Identity.Epoch(), identityVersion: g.state.Identity.Version(), configVersion: g.state.Version, expires: now.Add(2 * time.Minute), label: label}
	a.binding = deviceBrowserBinding("device-request-v1:" + a.id + ":" + a.browser + ":" + account.ID + ":" + a.epoch)
	c.pending[a.id] = a
	g.deviceIdentityWorkers.Add(1)
	g.mu.Unlock()
	defer g.deviceIdentityWorkers.Done()
	run, done := deviceRunContext(ctx, c)
	defer done()
	registration, e := g.passkeys.BeginRegistration(run, devicePendingUser(a), a.binding)
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || run.Err() != nil || c.pending[a.id] != a || !g.devicePendingLiveLocked(a) {
		if registration.ID != "" {
			g.passkeys.Cancel(registration.ID, a.binding)
		}
		g.dropDevicePendingLocked(a)
		return DeviceRegistration{}, fail("device_request_unavailable")
	}
	a.ceremony = registration.ID
	return DeviceRegistration{a.id, registration, a.expires}, nil
}
func (g *Gateway) devicePendingForProofLocked(id, browser, phase string) (*devicePending, error) {
	if g.deviceIdentity == nil {
		return nil, fail("device_unavailable")
	}
	g.pruneDevicePendingLocked()
	a := g.deviceIdentity.pending[id]
	if a == nil || !a.matchesBrowser(browser) || a.phase != phase {
		return nil, fail("device_request_unavailable")
	}
	return a, nil
}
func (g *Gateway) FinishDeviceRegistration(ctx context.Context, id, browser string, raw []byte) (DeviceProofChallenge, error) {
	if ctx == nil || ctx.Err() != nil {
		return DeviceProofChallenge{}, fail("device_request_unavailable")
	}
	g.mu.Lock()
	a, e := g.devicePendingForProofLocked(id, browser, "registering")
	if e != nil {
		g.mu.Unlock()
		return DeviceProofChallenge{}, e
	}
	a.phase = "verifying_registration"
	c := g.deviceIdentity
	ceremony := a.ceremony
	created := g.now().UTC()
	g.deviceIdentityWorkers.Add(1)
	g.mu.Unlock()
	defer g.deviceIdentityWorkers.Done()
	run, done := deviceRunContext(ctx, c)
	defer done()
	credential, e := g.passkeys.FinishRegistration(run, ceremony, a.binding, raw)
	if e != nil {
		g.mu.Lock()
		g.dropDevicePendingLocked(a)
		g.mu.Unlock()
		return DeviceProofChallenge{}, fail("device_proof_invalid")
	}
	data, e := json.Marshal(credential)
	record := passkeyRecord{ID: NewID(), AccountID: a.account.ID, Epoch: a.epoch, Origin: g.passkeyConfig.Origin, RPID: g.passkeyConfig.RPID, Label: a.label, Data: data, Created: created}
	if e == nil {
		_, e = parsePasskeyRecord(record)
	}
	var assertion passkey.Assertion
	if e == nil {
		user := devicePendingUser(a)
		user.Credentials = []webauthn.Credential{*credential}
		assertion, e = g.passkeys.BeginLogin(run, user, a.binding)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || run.Err() != nil || c.pending[id] != a || !g.devicePendingLiveLocked(a) {
		if assertion.ID != "" {
			g.passkeys.Cancel(assertion.ID, a.binding)
		}
		clear(data)
		g.dropDevicePendingLocked(a)
		return DeviceProofChallenge{}, fail("device_request_unavailable")
	}
	a.record = record
	a.phase = "proving"
	a.ceremony = assertion.ID
	return DeviceProofChallenge{a.id, assertion, a.expires}, nil
}
func deviceIdentityKeyDigest(r passkeyRecord) (string, error) {
	c, e := parsePasskeyRecord(r)
	if e != nil {
		return "", e
	}
	raw, e := json.Marshal(struct{ CredentialID, PublicKey []byte }{c.ID, c.PublicKey})
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func deviceVerificationCode() (string, error) {
	var b [8]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	s := base32.NewEncoding("23456789ABCDEFGHJKLMNPQRSTUVWXYZ").WithPadding(base32.NoPadding).EncodeToString(b[:])[:12]
	return s[:4] + "-" + s[4:8] + "-" + s[8:], nil
}
func (g *Gateway) FinishDeviceProof(ctx context.Context, id, browser string, raw []byte) (DeviceRequestStatus, error) {
	if ctx == nil || ctx.Err() != nil {
		return DeviceRequestStatus{}, fail("device_request_unavailable")
	}
	g.mu.Lock()
	a, e := g.devicePendingForProofLocked(id, browser, "proving")
	if e != nil {
		g.mu.Unlock()
		return DeviceRequestStatus{}, e
	}
	a.phase = "verifying_proof"
	c := g.deviceIdentity
	ceremony := a.ceremony
	g.deviceIdentityWorkers.Add(1)
	g.mu.Unlock()
	defer g.deviceIdentityWorkers.Done()
	run, done := deviceRunContext(ctx, c)
	defer done()
	credential, e := g.passkeys.FinishLogin(run, ceremony, a.binding, raw)
	var data []byte
	code := ""
	if e == nil {
		data, e = json.Marshal(credential)
	}
	if e == nil {
		code, e = deviceVerificationCode()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e != nil || run.Err() != nil || c.pending[id] != a || !g.devicePendingLiveLocked(a) {
		clear(data)
		g.dropDevicePendingLocked(a)
		return DeviceRequestStatus{}, fail("device_proof_invalid")
	}
	clear(a.record.Data)
	a.record.Data = data
	digest, e := deviceIdentityKeyDigest(a.record)
	if e != nil {
		g.dropDevicePendingLocked(a)
		return DeviceRequestStatus{}, fail("device_proof_invalid")
	}
	a.phase = "ready"
	a.code = code
	a.keyDigest = digest
	a.ceremony = ""
	return deviceRequestProjection(a), nil
}
func deviceRequestProjection(a *devicePending) DeviceRequestStatus {
	state := "pending"
	if a.phase == "approved" {
		state = "approved"
	}
	if a.phase == "ready" {
		state = "ready"
	}
	v := DeviceRequestStatus{RequestID: a.id, State: state, Expires: a.expires}
	if state == "ready" {
		v.Code = a.code
		v.KeyDigest = a.keyDigest
	}
	return v
}
func (g *Gateway) ReadDeviceRequest(id, browser string) (DeviceRequestStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deviceIdentity == nil {
		return DeviceRequestStatus{}, fail("device_unavailable")
	}
	g.pruneDevicePendingLocked()
	a := g.deviceIdentity.pending[id]
	if a == nil || !a.matchesBrowser(browser) {
		return DeviceRequestStatus{}, fail("device_request_unavailable")
	}
	return deviceRequestProjection(a), nil
}
func (g *Gateway) CancelDeviceRequest(id, browser string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deviceIdentity == nil {
		return
	}
	a := g.deviceIdentity.pending[id]
	if a != nil && a.matchesBrowser(browser) {
		g.dropDevicePendingLocked(a)
	}
}

// CancelDeviceRequestWithStatus linearizes against approval. Once accepted,
// cancellation only reports approved; revocation requires its own owner plan.
func (g *Gateway) CancelDeviceRequestWithStatus(id, browser string) (DeviceRequestStatus, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.deviceIdentity == nil {
		return DeviceRequestStatus{}, fail("device_unavailable")
	}
	g.pruneDevicePendingLocked()
	a := g.deviceIdentity.pending[id]
	if a == nil || !a.matchesBrowser(browser) {
		return DeviceRequestStatus{}, fail("device_request_unavailable")
	}
	v := deviceRequestProjection(a)
	if a.phase != "approved" {
		g.dropDevicePendingLocked(a)
		v.State = "cancelled"
		v.Code = ""
		v.KeyDigest = ""
	}
	return v, nil
}
