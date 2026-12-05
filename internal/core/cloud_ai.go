package core

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"happy.local/happy/internal/cloudinference"
)

const cloudAIProviderName = "openai"
const cloudAIConsent = "openai-external-disclosure-retention-and-charges-v1"
const cloudAIMaxReviews = 16
const cloudAIRate = 6

// These types are separate from the fixed-local AI contract. Only a user's
// exact typed Prompt is part of a review; no state, service names or history
// are accepted by this seam. There is no public route or startup wiring yet.
type CloudAIReview struct {
	ID       string    `json:"id"`
	Provider string    `json:"provider"`
	Model    string    `json:"model"`
	Prompt   string    `json:"prompt"`
	Consent  string    `json:"consent"`
	Expires  time.Time `json:"expires"`
}

func (CloudAIReview) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[private cloud inference review]")
}

type CloudAIResult struct {
	Status string `json:"status"`
	Text   string `json:"text,omitempty"`
}

func (CloudAIResult) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[private cloud inference receipt]")
}

type cloudAIProvider interface {
	Ask(context.Context, string) (string, error)
	Close()
}
type cloudAIPlan struct {
	authority          Principal
	version, idVersion uint64
	prompt             string
	deadline           time.Time
	status, text       string
	cancel             context.CancelFunc
}

func (*cloudAIPlan) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "[private cloud inference plan]")
}

type cloudAIController struct {
	provider cloudAIProvider
	plans    map[string]*cloudAIPlan
	starts   []time.Time
	cancel   context.CancelFunc
	done     sync.WaitGroup
	running  bool
}

func (g *Gateway) initCloudAI(provider cloudAIProvider) {
	_ = g.InstallCloudInference(provider)
}

// InstallCloudInference is a trusted in-process installation seam, not an
// HTTP setting. Production startup does not call it in this checkpoint.
func (g *Gateway) InstallCloudInference(provider cloudAIProvider) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || provider == nil || g.cloudAI != nil || g.state.Identity == nil {
		return fail("cloudai_unavailable")
	}
	life, cancel := context.WithCancel(context.Background())
	a := &cloudAIController{provider: provider, plans: map[string]*cloudAIPlan{}, cancel: cancel}
	g.cloudAI = a
	a.done.Add(1)
	go func() {
		defer a.done.Done()
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-ticker.C:
				g.mu.Lock()
				g.cloudAIPruneLocked()
				g.mu.Unlock()
			}
		}
	}()
	return nil
}
func (g *Gateway) cloudAIOwnerLocked(p Principal) error {
	if err := g.localAIOwnerLocked(p); err != nil {
		return err
	}
	// Initial cloud consent is restricted to a directly authenticated local
	// owner; delegated or other login sources do not inherit egress authority.
	if p.authority.source != authoritySourceLocalPassword {
		return fail("forbidden")
	}
	return nil
}

func (g *Gateway) validCloudAIPlanLocked(p *cloudAIPlan) bool {
	return !g.closed && g.now().Before(p.deadline) && g.cloudAIOwnerLocked(p.authority) == nil &&
		p.version == g.state.Version && p.idVersion == g.state.Identity.Version()
}
func (g *Gateway) cloudAIPruneLocked() {
	a := g.cloudAI
	if a == nil {
		return
	}
	for id, p := range a.plans {
		if !g.validCloudAIPlanLocked(p) {
			if p.cancel != nil {
				p.cancel()
			}
			p.prompt, p.text = "", ""
			delete(a.plans, id)
		}
	}
	cutoff := g.now().Add(-5 * time.Minute)
	n := 0
	for _, start := range a.starts {
		if start.After(cutoff) {
			a.starts[n] = start
			n++
		}
	}
	a.starts = a.starts[:n]
}

type CloudAICapability struct {
	Available bool   `json:"available"`
	Provider  string `json:"provider,omitempty"`
	Model     string `json:"model,omitempty"`
	MaxInput  int    `json:"maxInputBytes,omitempty"`
}

func (g *Gateway) CloudAICapability(p Principal) (CloudAICapability, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.cloudAIOwnerLocked(p); err != nil {
		return CloudAICapability{}, err
	}
	if g.closed || g.cloudAI == nil {
		return CloudAICapability{}, nil
	}
	return CloudAICapability{true, cloudAIProviderName, cloudinference.Model, cloudinference.MaxInput}, nil
}

func (g *Gateway) PreviewCloudAI(p Principal, prompt string) (CloudAIReview, error) {
	if len(prompt) > cloudinference.MaxInput || !utf8.ValidString(prompt) ||
		strings.TrimSpace(prompt) == "" || strings.ContainsRune(prompt, 0) {
		return CloudAIReview{}, fail("invalid_input")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudAIOwnerLocked(p); e != nil {
		return CloudAIReview{}, e
	}
	a := g.cloudAI
	if g.closed || a == nil {
		return CloudAIReview{}, fail("cloudai_unavailable")
	}
	g.cloudAIPruneLocked()
	if len(a.plans) >= cloudAIMaxReviews {
		return CloudAIReview{}, fail("cloudai_capacity")
	}
	id := NewID()
	expiry := g.now().Add(2 * time.Minute)
	a.plans[id] = &cloudAIPlan{authority: p, version: g.state.Version, idVersion: g.state.Identity.Version(), prompt: prompt, deadline: expiry, status: "reviewed"}
	return CloudAIReview{ID: id, Provider: cloudAIProviderName, Model: cloudinference.Model, Prompt: prompt, Consent: cloudAIConsent, Expires: expiry}, nil
}

// ConfirmCloudAI deliberately cannot be replayed, including with the exact
// same plan. If a receipt is lost the original issued session can use Result.
func (g *Gateway) ConfirmCloudAI(ctx context.Context, p Principal, id, provider, consent string) (CloudAIResult, error) {
	if ctx == nil || provider != cloudAIProviderName || consent != cloudAIConsent || len(id) == 0 || len(id) > 128 {
		return CloudAIResult{}, fail("invalid_input")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudAIOwnerLocked(p); e != nil {
		return CloudAIResult{}, e
	}
	if g.closed || g.cloudAI == nil {
		return CloudAIResult{}, fail("cloudai_unavailable")
	}
	g.cloudAIPruneLocked()
	a := g.cloudAI
	plan := a.plans[id]
	if plan == nil || plan.authority.authority != p.authority {
		return CloudAIResult{}, fail("plan_missing")
	}
	if plan.status != "reviewed" {
		return CloudAIResult{}, fail("approval_consumed")
	}
	if a.running {
		return CloudAIResult{}, fail("cloudai_busy")
	}
	if len(a.starts) >= cloudAIRate {
		return CloudAIResult{}, fail("rate_limited")
	}
	if ctx.Err() != nil {
		return CloudAIResult{}, fail("cloudai_request_expired")
	}
	end := time.Now().Add(25 * time.Second)
	if p.authority.expires.Before(end) {
		end = p.authority.expires
	}
	if limit, ok := g.deviceSourceExpiryLocked(p.authority); ok && limit.Before(end) {
		end = limit
	}
	run, cancel := context.WithDeadline(context.Background(), end)
	if run.Err() != nil {
		cancel()
		return CloudAIResult{}, fail("cloudai_request_expired")
	}
	plan.cancel = cancel
	plan.deadline = g.now().Add(25*time.Second + 5*time.Minute)
	plan.status = "running"
	prompt := plan.prompt
	plan.prompt = ""
	a.running = true
	a.starts = append(a.starts, g.now())
	a.done.Add(1)
	go g.askCloudAI(a, plan, run, prompt)
	return CloudAIResult{Status: "running"}, nil
}

func (g *Gateway) askCloudAI(a *cloudAIController, p *cloudAIPlan, ctx context.Context, prompt string) {
	defer a.done.Done()
	var text string
	var e error
	if ctx.Err() == nil {
		text, e = a.provider.Ask(ctx, prompt)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a.running = false
	if g.validCloudAIPlanLocked(p) && p.status == "running" {
		p.status = "no_result"
		if ctx.Err() == nil && e == nil && len(text) <= cloudinference.MaxOutput && utf8.ValidString(text) && strings.TrimSpace(text) != "" && !strings.ContainsRune(text, 0) {
			p.text = text
			p.status = "succeeded"
		}
	}
	p.cancel()
	p.cancel = nil
}

func (g *Gateway) CloudAIResult(p Principal, id string) (CloudAIResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.cloudAIOwnerLocked(p); e != nil {
		return CloudAIResult{}, e
	}
	if g.closed || g.cloudAI == nil {
		return CloudAIResult{}, fail("cloudai_unavailable")
	}
	g.cloudAIPruneLocked()
	plan := g.cloudAI.plans[id]
	if plan == nil || plan.authority.authority != p.authority || plan.status == "reviewed" {
		return CloudAIResult{}, fail("plan_missing")
	}
	return CloudAIResult{Status: plan.status, Text: plan.text}, nil
}

// CancelCloudAI clears a pending review or discards the local result and stops
// local waiting. It does not establish whether the provider saw the request.
func (g *Gateway) CancelCloudAI(p Principal, id string) (CloudAIResult, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.cloudAIOwnerLocked(p); err != nil {
		return CloudAIResult{}, err
	}
	if g.closed || g.cloudAI == nil {
		return CloudAIResult{}, fail("cloudai_unavailable")
	}
	g.cloudAIPruneLocked()
	plan := g.cloudAI.plans[id]
	if plan == nil || plan.authority.authority != p.authority {
		return CloudAIResult{}, fail("plan_missing")
	}
	plan.prompt, plan.text = "", ""
	if plan.cancel != nil {
		plan.cancel()
	}
	plan.status = "cancelled_locally"
	return CloudAIResult{Status: plan.status}, nil
}

func (g *Gateway) closeCloudAILocked() {
	if g.cloudAI != nil {
		g.cloudAI.cancel()
		g.cloudAIPruneLocked()
	}
}
func (g *Gateway) joinCloudAI() {
	if g.cloudAI != nil {
		g.cloudAI.done.Wait()
		g.cloudAI.provider.Close()
	}
}
