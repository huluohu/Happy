package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"net/netip"
	"time"
)

// Overview is what the overview page shows: how the instance is doing, what
// needs attention and what happened lately. Everything in it is already
// limited to what the asking principal may see.
type Overview struct {
	// ObservedAt is when the gateway assembled this overview.
	ObservedAt time.Time `json:"observedAt"`
	// PublicAddress is the address seen in the most recent observation, never
	// a live lookup; it is empty when nothing has observed one yet.
	PublicAddress   string              `json:"publicAddress"`
	PublicAddressAt time.Time           `json:"publicAddressAt,omitzero"`
	Services        []OverviewService   `json:"services"`
	Jobs            []OverviewJob       `json:"jobs"`
	Attention       []OverviewAttention `json:"attention"`
	Counts          OverviewCounts      `json:"counts"`
}

type OverviewService struct {
	Name           string `json:"name"`
	Kind           string `json:"kind"`
	Enabled        bool   `json:"enabled"`
	Runtime        string `json:"runtime"`
	NeedsAttention bool   `json:"needsAttention"`
}

type OverviewJob struct {
	ID          string    `json:"id"`
	Operation   string    `json:"operation"`
	Status      string    `json:"status"`
	At          time.Time `json:"at"`
	ServiceName string    `json:"serviceName"`
}

// OverviewAttention is one thing worth acting on. Message names the text to
// show; Service and Job name what it concerns.
type OverviewAttention struct {
	Message string `json:"message"`
	Service string `json:"service,omitempty"`
	Job     string `json:"job,omitempty"`
}

type OverviewCounts struct {
	Services   int `json:"services"`
	Running    int `json:"running"`
	FailedJobs int `json:"failedJobs"`
	TodayJobs  int `json:"todayJobs"`
}

const (
	overviewJobs        = 8
	overviewFailureAge  = 24 * time.Hour
	attentionFailed     = "service_failed"
	attentionNotRunning = "service_not_running"
	attentionStillOn    = "service_still_running"
	attentionJobFailed  = "job_failed"
	attentionJobUnknown = "job_unknown"
)

// Overview assembles the overview page's data from what the principal may
// see. Nothing here touches the network.
func (g *Gateway) Overview(p Principal) (Overview, error) {
	state, e := g.Snapshot(p)
	if e != nil {
		return Overview{}, e
	}
	g.mu.Lock()
	now := g.now()
	g.mu.Unlock()
	view := summarizeOverview(state, now)
	view.PublicAddress, view.PublicAddressAt = latestObservation(state, now)
	if address, at := g.autoDNSObservation(p); at.After(view.PublicAddressAt) {
		view.PublicAddress, view.PublicAddressAt = address, at
	}
	return view, nil
}

// serviceTrouble says whether a service is not in the state its configuration
// asks for, and why. A service that is starting or stopping is on its way.
func serviceTrouble(s Spec, runtime string) string {
	if runtime == "starting" || runtime == "stopping" {
		return ""
	}
	wanted := desiredRuntime(s)
	if runtime == wanted {
		return ""
	}
	if !s.Enabled {
		return attentionStillOn
	}
	if runtime == "failed" {
		return attentionFailed
	}
	return attentionNotRunning
}

func summarizeOverview(state State, now time.Time) Overview {
	view := Overview{ObservedAt: now, Services: []OverviewService{}, Jobs: []OverviewJob{}, Attention: []OverviewAttention{}}
	for _, s := range state.Services {
		runtime := state.Runtime[s.Name]
		if runtime == "" {
			runtime = "stopped"
		}
		trouble := serviceTrouble(s, runtime)
		view.Services = append(view.Services, OverviewService{Name: s.Name, Kind: serviceKind(s), Enabled: s.Enabled, Runtime: runtime, NeedsAttention: trouble != ""})
		view.Counts.Services++
		// Online means exactly the state the configuration asks for; a service
		// that is still starting is not online yet, though nothing is wrong.
		if s.Enabled && runtime == desiredRuntime(s) {
			view.Counts.Running++
		}
		if trouble != "" {
			view.Attention = append(view.Attention, OverviewAttention{Message: trouble, Service: s.Name})
		}
	}
	year, month, day := now.Date()
	today := time.Date(year, month, day, 0, 0, 0, 0, now.Location())
	for i := len(state.Jobs) - 1; i >= 0; i-- {
		j := state.Jobs[i]
		if !j.At.Before(today) {
			view.Counts.TodayJobs++
		}
		if len(view.Jobs) < overviewJobs {
			view.Jobs = append(view.Jobs, OverviewJob{ID: j.ID, Operation: j.Operation, Status: j.Status, At: j.At, ServiceName: j.Service})
		}
		switch {
		case j.Status == "unknown":
			view.Attention = append(view.Attention, OverviewAttention{Message: attentionJobUnknown, Service: j.Service, Job: j.ID})
			view.Counts.FailedJobs++
		case j.Status == "failed" && now.Sub(j.At) <= overviewFailureAge:
			view.Attention = append(view.Attention, OverviewAttention{Message: attentionJobFailed, Service: j.Service, Job: j.ID})
			view.Counts.FailedJobs++
		}
	}
	return view
}

// latestObservation is the public address seen by the most recent successful
// STUN probe, with the time it was seen. A probe records address and port;
// the port is the probe's own and is dropped.
func latestObservation(state State, now time.Time) (string, time.Time) {
	var address string
	var at time.Time
	for _, j := range state.Jobs {
		if j.Operation != stunProbeOperation || j.Status != "succeeded" || j.STUN == nil {
			continue
		}
		mapped, e := netip.ParseAddrPort(j.STUN.Mapped)
		seen := j.STUN.ObservedAt
		if e != nil || !seen.After(at) || seen.After(now) {
			continue
		}
		address, at = mapped.Addr().String(), seen
	}
	return address, at
}

// autoDNSObservation is the address the latest finished DDNS run observed, as
// recorded: the subsystem reports what was seen, never a live provider value.
func (g *Gateway) autoDNSObservation(p Principal) (string, time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.AutoDNS == nil {
		return "", time.Time{}
	}
	view, e := decodeAutoDomain(g.state.AutoDNS)
	if e != nil {
		return "", time.Time{}
	}
	return latestAutoObservation(view, func(service string) bool { return auditAccess(p, service) })
}

func latestAutoObservation(view autoDomainView, maySee func(string) bool) (string, time.Time) {
	var address string
	var at time.Time
	for _, r := range view.known {
		o := r.Observation
		if o == nil || o.Address == "" || !maySee(r.Service) {
			continue
		}
		seen, e := autoddnsmodel.ParseUTC(o.ObservedAt)
		if e != nil || !seen.After(at) {
			continue
		}
		address, at = o.Address, seen
	}
	return address, at
}
