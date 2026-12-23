package core

import (
	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/identity"
	"strings"
	"testing"
	"time"
)

var overviewNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func overviewState() State {
	return State{
		Services: []Spec{{Name: "web", Kind: "http", Enabled: true}, {Name: "relay", Kind: "tcp", Enabled: true}, {Name: "off", Kind: "tcp"}, {Name: "waking", Kind: "tcp", Enabled: true}},
		Runtime:  map[string]string{"web": "listening", "relay": "failed", "off": "stopped", "waking": "starting"},
		Jobs: []Job{
			{ID: "oldest", Operation: "a", Status: "succeeded", At: overviewNow.Add(-48 * time.Hour), Service: "web"},
			{ID: "old-failure", Operation: "b", Status: "failed", At: overviewNow.Add(-30 * time.Hour), Service: "web"},
			{ID: "unknown", Operation: "c", Status: "unknown", At: overviewNow.Add(-40 * time.Hour), Service: "relay"},
			{ID: "today-ok", Operation: "d", Status: "succeeded", At: overviewNow.Add(-3 * time.Hour), Service: "web"},
			{ID: "today-failure", Operation: "e", Status: "failed", At: overviewNow.Add(-2 * time.Hour), Service: "relay"},
		},
	}
}

func TestOverviewSummarizesServicesAndJobs(t *testing.T) {
	view := summarizeOverview(overviewState(), overviewNow)
	want := []OverviewService{
		{Name: "web", Kind: "http", Enabled: true, Runtime: "listening"},
		{Name: "relay", Kind: "tcp", Enabled: true, Runtime: "failed", NeedsAttention: true},
		{Name: "off", Kind: "tcp", Runtime: "stopped"},
		{Name: "waking", Kind: "tcp", Enabled: true, Runtime: "starting"},
	}
	if len(view.Services) != len(want) {
		t.Fatalf("services: %+v", view.Services)
	}
	for i := range want {
		if view.Services[i] != want[i] {
			t.Fatalf("service %d: %+v, want %+v", i, view.Services[i], want[i])
		}
	}
	if view.Counts != (OverviewCounts{Services: 4, Running: 1, FailedJobs: 2, TodayJobs: 2}) {
		t.Fatalf("counts: %+v", view.Counts)
	}
	// Newest first.
	var order []string
	for _, j := range view.Jobs {
		order = append(order, j.ID)
	}
	if strings.Join(order, ",") != "today-failure,today-ok,unknown,old-failure,oldest" {
		t.Fatalf("jobs: %v", order)
	}
	if view.Jobs[0] != (OverviewJob{ID: "today-failure", Operation: "e", Status: "failed", At: overviewNow.Add(-2 * time.Hour), ServiceName: "relay"}) {
		t.Fatalf("job projection: %+v", view.Jobs[0])
	}
	// Services first, then jobs from the newest.
	wantAttention := []OverviewAttention{
		{Message: attentionFailed, Service: "relay"},
		{Message: attentionJobFailed, Service: "relay", Job: "today-failure"},
		{Message: attentionJobUnknown, Service: "relay", Job: "unknown"},
	}
	if len(view.Attention) != len(wantAttention) {
		t.Fatalf("attention: %+v", view.Attention)
	}
	for i := range wantAttention {
		if view.Attention[i] != wantAttention[i] {
			t.Fatalf("attention %d: %+v, want %+v", i, view.Attention[i], wantAttention[i])
		}
	}
}

func TestOverviewKeepsOnlyTheLatestJobs(t *testing.T) {
	state := State{Jobs: []Job{}}
	for i := 0; i < 30; i++ {
		state.Jobs = append(state.Jobs, Job{ID: string(rune('a' + i)), Status: "succeeded", At: overviewNow.Add(time.Duration(i) * time.Minute)})
	}
	view := summarizeOverview(state, overviewNow)
	if len(view.Jobs) != overviewJobs || view.Jobs[0].ID != string(rune('a'+29)) || view.Jobs[7].ID != string(rune('a'+22)) {
		t.Fatalf("jobs: %+v", view.Jobs)
	}
	if view.Counts.TodayJobs != 30 || view.Counts.FailedJobs != 0 || len(view.Attention) != 0 {
		t.Fatalf("counts: %+v, attention %+v", view.Counts, view.Attention)
	}
}

func TestOverviewServiceTroubleFollowsTheDesiredState(t *testing.T) {
	for _, tc := range []struct {
		spec    Spec
		runtime string
		want    string
	}{
		{Spec{Name: "a", Kind: "tcp", Enabled: true}, "listening", ""},
		{Spec{Name: "a", Kind: "tcp", Enabled: true}, "stopped", attentionNotRunning},
		{Spec{Name: "a", Kind: "tcp", Enabled: true}, "starting", ""},
		{Spec{Name: "a", Kind: "tcp", Enabled: true}, "stopping", ""},
		{Spec{Name: "a", Kind: "tcp", Enabled: true}, "failed", attentionFailed},
		{Spec{Name: "a", Kind: "stun", Enabled: true}, "stun_configured", ""},
		{Spec{Name: "a", Kind: "stun", Enabled: true}, "listening", attentionNotRunning},
		{Spec{Name: "a", Kind: "tcp"}, "stopped", ""},
		{Spec{Name: "a", Kind: "tcp"}, "listening", attentionStillOn},
		{Spec{Name: "a", Kind: "tcp"}, "stopping", ""},
	} {
		if got := serviceTrouble(tc.spec, tc.runtime); got != tc.want {
			t.Fatalf("%s %s %q: %q, want %q", tc.spec.Kind, enabled(tc.spec), tc.runtime, got, tc.want)
		}
	}
}

func enabled(s Spec) string {
	if s.Enabled {
		return "enabled"
	}
	return "disabled"
}

func TestOverviewCountsTodayInTheServersTimeZone(t *testing.T) {
	zone := time.FixedZone("fixture", 8*60*60)
	midnight := time.Date(2026, 12, 23, 0, 0, 0, 0, zone)
	state := State{Jobs: []Job{
		{ID: "before-midnight", Status: "succeeded", At: midnight.Add(-time.Minute)},
		{ID: "after-midnight", Status: "succeeded", At: midnight.Add(time.Minute)},
	}}
	view := summarizeOverview(state, midnight.Add(time.Hour))
	if view.Counts.TodayJobs != 1 {
		t.Fatalf("today's jobs: %+v", view.Counts)
	}
}

func TestOverviewPublicAddressIsTheLatestObservation(t *testing.T) {
	state := State{Jobs: []Job{
		{Operation: stunProbeOperation, Status: "succeeded", STUN: &STUNObservation{Mapped: "203.0.113.1:4000", ObservedAt: overviewNow.Add(-2 * time.Hour)}},
		{Operation: stunProbeOperation, Status: "succeeded", STUN: &STUNObservation{Mapped: "[2001:db8::1]:4001", ObservedAt: overviewNow.Add(-time.Hour)}},
		{Operation: stunProbeOperation, Status: "failed", STUN: &STUNObservation{Mapped: "203.0.113.9:4002", ObservedAt: overviewNow.Add(-time.Minute)}},
		{Operation: stunProbeOperation, Status: "succeeded", STUN: &STUNObservation{Mapped: "203.0.113.9:4003", ObservedAt: overviewNow.Add(time.Minute)}},
		{Operation: stunProbeOperation, Status: "succeeded", STUN: &STUNObservation{Mapped: "not an address", ObservedAt: overviewNow.Add(-time.Second)}},
	}}
	// Only finished, well-formed observations from the past count; the port is dropped.
	if address, at := latestObservation(state, overviewNow); address != "2001:db8::1" || !at.Equal(overviewNow.Add(-time.Hour)) {
		t.Fatalf("%q at %v", address, at)
	}
	if address, at := latestObservation(State{}, overviewNow); address != "" || !at.IsZero() {
		t.Fatal("an observation was invented", address, at)
	}
	runs := autoDomainView{known: map[string]autoddnsmodel.RunEvidence{
		"older":       {Service: "ddns", Observation: &autoddnsmodel.ObservationEvidence{Address: "198.51.100.1", ObservedAt: "2026-12-23T07:00:00.000000000Z"}},
		"newer":       {Service: "ddns", Observation: &autoddnsmodel.ObservationEvidence{Address: "198.51.100.2", ObservedAt: "2026-12-23T09:00:00.000000000Z"}},
		"hidden":      {Service: "secret", Observation: &autoddnsmodel.ObservationEvidence{Address: "198.51.100.3", ObservedAt: "2026-12-23T09:30:00.000000000Z"}},
		"malformed":   {Service: "ddns", Observation: &autoddnsmodel.ObservationEvidence{Address: "198.51.100.4", ObservedAt: "yesterday"}},
		"addressless": {Service: "ddns", Observation: &autoddnsmodel.ObservationEvidence{Address: "", ObservedAt: "2026-12-23T09:45:00.000000000Z"}},
	}}
	address, at := latestAutoObservation(runs, func(service string) bool { return service != "secret" })
	if address != "198.51.100.2" || !at.Equal(time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("%q at %v", address, at)
	}
	if address, _ := latestAutoObservation(runs, func(string) bool { return false }); address != "" {
		t.Fatal("a hidden observation was reported", address)
	}
}

func TestOverviewShowsOnlyWhatThePrincipalMaySee(t *testing.T) {
	g := openTest(t)
	// A fixed clock, set before any authority is minted so that it is live.
	g.mu.Lock()
	g.now = func() time.Time { return overviewNow }
	g.mu.Unlock()
	book := fixtureIdentity(t)
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic scoped reader fixture password")
	if e != nil {
		t.Fatal(e)
	}
	book, e = book.Apply(book.Accounts()[0].ID, book.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "reader", DisplayName: "Reader", Role: "viewer", Scoped: true, ServiceNames: []string{"web"}}, Verifier: verifier})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.installIdentity(book); e != nil {
		t.Fatal(e)
	}
	owner, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "owner-session")
	if e != nil {
		t.Fatal(e)
	}
	reader, e := g.AuthenticateIdentity("reader", "synthetic scoped reader fixture password", "reader-session")
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	g.state.Services = []Spec{{Name: "web", Kind: "http", Enabled: true}, {Name: "relay", Kind: "tcp", Enabled: true}}
	g.state.Jobs = []Job{
		{ID: "web-job", Operation: "a", Status: "succeeded", At: overviewNow.Add(-time.Hour), Service: "web"},
		{ID: "relay-job", Operation: "b", Status: "failed", At: overviewNow.Add(-time.Hour), Service: "relay"},
	}
	g.runtime = map[string]string{"web": "listening", "relay": "failed"}
	g.mu.Unlock()

	full, e := g.Overview(owner)
	if e != nil || full.Counts != (OverviewCounts{Services: 2, Running: 1, FailedJobs: 1, TodayJobs: 2}) || len(full.Jobs) != 2 || len(full.Attention) != 2 || full.PublicAddress != "" {
		t.Fatalf("owner overview: %+v (%v)", full, e)
	}
	part, e := g.Overview(reader)
	if e != nil || part.Counts != (OverviewCounts{Services: 1, Running: 1, FailedJobs: 0, TodayJobs: 1}) || len(part.Services) != 1 || part.Services[0].Name != "web" || len(part.Jobs) != 1 || part.Jobs[0].ID != "web-job" || len(part.Attention) != 0 {
		t.Fatalf("reader overview: %+v (%v)", part, e)
	}
	if _, e = g.Overview(Principal{}); e == nil || e.Error() != "unauthorized" {
		t.Fatal("an unknown principal got an overview", e)
	}
	g.Close()
	if _, e = g.Overview(owner); e == nil {
		t.Fatal("a closed gateway produced an overview")
	}
}
