package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/wolwire"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Only synthetic inventory; no system adapter or host enumeration is used.
type wolFixture struct {
	inventoryEntered, inventoryRelease chan struct{}
	closeEntered, closeRelease         chan struct{}
	closeErr                           error
	mu                                 sync.Mutex
	inventory                          wolwire.InterfaceInventory
	interfaces                         atomic.Int32
	prepares                           atomic.Int32
	writes                             atomic.Int32
	closes                             atomic.Int32
	entered, release                   chan struct{}
	result                             wolwire.SendResult
	prepareErr                         error
}

func newWOLFixture() *wolFixture {
	return &wolFixture{inventory: wolwire.InterfaceInventory{InterfaceCount: 1, AddressCount: 1, Addresses: []wolwire.InterfaceAddress{{Index: 7, Name: "fixture0", SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Up: true, Broadcast: true}}, LocalIPv4: []string{"192.168.44.2"}}, result: wolwire.SendResult{Disposition: wolwire.Accepted102}}
}
func (f *wolFixture) Interfaces() (wolwire.InterfaceInventory, error) {
	call := f.interfaces.Add(1)
	if call == 2 && f.inventoryEntered != nil {
		close(f.inventoryEntered)
		<-f.inventoryRelease
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.inventory
	i.Addresses = append([]wolwire.InterfaceAddress{}, i.Addresses...)
	i.LocalIPv4 = append([]string{}, i.LocalIPv4...)
	return i, nil
}
func (f *wolFixture) Prepare(ctx context.Context, target wolwire.Target, packet [102]byte) (wolwire.PreparedSender, error) {
	f.prepares.Add(1)
	if f.entered != nil {
		close(f.entered)
		<-f.release
	}
	if f.prepareErr != nil {
		return nil, f.prepareErr
	}
	return &wolFixtureSender{f: f}, nil
}

type wolFixtureSender struct{ f *wolFixture }

func (s *wolFixtureSender) WriteOnce(time.Time) wolwire.SendResult {
	s.f.writes.Add(1)
	return s.f.result
}
func (s *wolFixtureSender) Close() error {
	s.f.closes.Add(1)
	if s.f.closeEntered != nil {
		close(s.f.closeEntered)
		<-s.f.closeRelease
	}
	return s.f.closeErr
}
func wolGateway(t *testing.T, f *wolFixture) (*Gateway, Principal) {
	t.Helper()
	g, e := OpenWithWOLAdapter(filepath.Join(t.TempDir(), "state.json"), OpenOptions{}, f)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(g.Close)
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "wol-fixture-session")
	if e != nil {
		t.Fatal(e)
	}
	return g, p
}
func wolSpec() Spec {
	return Spec{Kind: "wol", Name: "sleeping-device", Enabled: true, WOL: &WOLConfig{MAC: "02:11:22:33:44:55", InterfaceName: "fixture0", SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Mode: "unicast", DestinationIPv4: "192.168.44.3", Port: 9}}
}
func saveWOL(t *testing.T, g *Gateway, p Principal, s Spec) {
	t.Helper()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.Execute(p, plan.ID, NewID())
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
}
func awaitWOL(t *testing.T, g *Gateway, p Principal, id string) Job {
	t.Helper()
	g.wolWorkers.Wait()
	r, e := g.ReadWOLSend(p, id)
	if e != nil {
		t.Fatal(e)
	}
	if r.Job.Status == "running" {
		t.Fatal("worker left running")
	}
	return r.Job
}

func TestWOLPassiveConfigurationAndStartup(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	s := wolSpec()
	s.WOL.MAC = "02-11-22-33-44-55"
	saveWOL(t, g, p, s)
	if g.state.Services[0].WOL.MAC != "02:11:22:33:44:55" {
		t.Fatal("MAC not normalized")
	}
	s = g.state.Services[0]
	s.Enabled = false
	saveWOL(t, g, p, s)
	s.Enabled = true
	saveWOL(t, g, p, s)
	if _, e := g.PublicState(p); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := OpenWithWOLAdapter(path, OpenOptions{}, f)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if f.interfaces.Load() != 0 || f.prepares.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("passive operation called adapter")
	}
	if reopened.state.Schema != 18 || reopened.runtime[s.Name] != "wol_configured" {
		t.Fatal(reopened.state.Schema, reopened.runtime)
	}
}
func TestWOLConfigOldOrNewOwnerGate(t *testing.T) {
	g := openTest(t)
	if _, e := g.Preview(owner, wolSpec()); e == nil || e.Error() != "wol_owner_required" {
		t.Fatal(e)
	}
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	scoped := p
	scoped.Scoped = true // Metadata forgery is rejected before owner checks.
	if _, e := g.Preview(scoped, Spec{Name: wolSpec().Name, Kind: "stun", STUN: &STUNConfig{Server: "127.0.0.1:3478", TimeoutMS: 500, Attempts: 1}}); e == nil {
		t.Fatal("old WOL bypass")
	}
	duplicate := wolSpec()
	duplicate.Name = "alias"
	if _, e := g.Preview(p, duplicate); e == nil || e.Error() != "wol_duplicate_mac" {
		t.Fatal(e)
	}
	bad := wolSpec()
	bad.Target = "127.0.0.1:9999"
	if _, e := g.Preview(p, bad); e == nil {
		t.Fatal("unrelated shape admitted")
	}
}
func TestWOLFrontierCanonicalEncoding(t *testing.T) {
	mac := "02:11:22:33:44:55"
	ids := []string{strings.Repeat("1", 48), strings.Repeat("2", 48)}
	jobs := []Job{}
	oracle := func(ord []uint64, names []string) string {
		b := append([]byte("happy.wol.unknown.v1\x00"), []byte{2, 17, 34, 51, 68, 85}...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(ord)))
		for i, n := range ord {
			b = binary.BigEndian.AppendUint64(b, n)
			id, _ := hex.DecodeString(names[i])
			b = append(b, id...)
		}
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	frontier, e := wolFrontier(jobs, mac)
	if e != nil || frontier.UnknownDigest != oracle(nil, nil) || frontier.Ordinal != 0 {
		t.Fatal(frontier, e)
	}
	for i, id := range ids {
		jobs = append(jobs, Job{ID: id, Operation: wolSendOperation, Status: "unknown", At: time.Unix(1, 0), WOL: &WOLIntent{Ordinal: uint64(i + 1), Review: WOLReview{Target: WOLTarget{Config: *wolSpec().WOL}}}})
	}
	unrelated := cloneJob(jobs[0])
	unrelated.ID = strings.Repeat("3", 48)
	unrelated.WOL.Review.Target.Config.MAC = "02:11:22:33:44:66"
	frontier, e = wolFrontier([]Job{jobs[1], unrelated, jobs[0]}, mac)
	if e != nil || frontier.UnknownDigest != oracle([]uint64{1, 2}, ids) || frontier.LatestUnknownJobID != ids[1] || frontier.Ordinal != 2 {
		t.Fatal(frontier, e)
	}
	for _, n := range []uint64{0, 1, 3} {
		broken := append([]Job{}, jobs...)
		intent := *broken[1].WOL
		intent.Ordinal = n
		broken[1].WOL = &intent
		if _, e = wolFrontier(broken, mac); e == nil {
			t.Fatal("malformed sequence accepted", n)
		}
	}
}
func TestWOLIntentCASAndIdempotency(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	a, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	b, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	if a.IdentityVersion == 0 || a.WOL == nil || a.Before == nil || !reflect.DeepEqual(*a.Before, a.After) {
		t.Fatal("incomplete review", a)
	}
	if _, e = g.Execute(p, a.ID, "generic"); e == nil || e.Error() != "typed_operation_required" {
		t.Fatal(e)
	}
	first, e := g.ExecuteWOLSend(p, a.ID, "one-packet")
	if e != nil || first.Status != "running" || first.WOL.Ordinal != 1 {
		t.Fatal(first, e)
	}
	terminal := awaitWOL(t, g, p, first.ID)
	if terminal.Status != "succeeded" || terminal.Code != "wol_socket_accepted" {
		t.Fatal(terminal)
	}
	if _, e = g.ExecuteWOLSend(p, b.ID, "stale"); e == nil || e.Error() != "wol_frontier_conflict" {
		t.Fatal(e)
	}
	replay, e := g.ExecuteWOLSend(p, a.ID, "one-packet")
	if e != nil || replay.ID != first.ID {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWOLSend(p, a.ID, "new-key"); e == nil || e.Error() != "approval_consumed" {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, a.ID, "one-packet"); e == nil || e.Error() != "typed_operation_required" {
		t.Fatal(e)
	}
	if f.writes.Load() != 1 || f.prepares.Load() != 1 {
		t.Fatal("retransmission")
	}
	raw, _ := json.Marshal(terminal)
	if strings.Contains(string(raw), "one-packet") || strings.Contains(string(raw), p.Session) {
		t.Fatal("private fields projected")
	}
}
func TestWOLFreshUnknownReviewAndAck(t *testing.T) {
	f := newWOLFixture()
	f.result = wolwire.SendResult{Disposition: wolwire.InvokedUncertain, Code: "wol_send_unknown"}
	g, p := wolGateway(t, f)
	saveWOL(t, g, p, wolSpec())
	plan, e := g.PreviewWOLSend(p, wolSpec().Name, "")
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteWOLSend(p, plan.ID, "unknown")
	if e != nil {
		t.Fatal(e)
	}
	g.wolWorkers.Wait()
	if _, e = g.PreviewWOLSend(p, wolSpec().Name, ""); e == nil || e.Error() != "wol_ack_required" {
		t.Fatal(e)
	}
	r, e := g.ReadWOLSend(p, j.ID)
	if e != nil || r.UnknownReview == nil {
		t.Fatal(r, e)
	}
	ack, e := g.AcknowledgeWOLUnknown(p, r.UnknownReview.ID)
	if e != nil || !ack.Expires.Equal(r.UnknownReview.Expires) {
		t.Fatal(ack, e)
	}
	if _, e = g.AcknowledgeWOLUnknown(p, r.UnknownReview.ID); e == nil || e.Error() != "approval_binding" {
		t.Fatal(e)
	}
	next, e := g.PreviewWOLSend(p, wolSpec().Name, ack.ID)
	if e != nil || !next.WOL.UnknownAcknowledged || next.Expires.After(ack.Expires) {
		t.Fatal(next, e)
	}
	if _, e = g.PreviewWOLSend(p, wolSpec().Name, ack.ID); e == nil {
		t.Fatal("ack reused")
	}
	if g.state.Jobs[len(g.state.Jobs)-1].Status != "unknown" {
		t.Fatal("ack resolved history")
	}
}

func TestWOLGroupPersistsWithoutNetworkEffect(t *testing.T) {
	f := newWOLFixture()
	g, p := wolGateway(t, f)
	raw, err := json.Marshal(wolSpec())
	if err != nil {
		t.Fatal(err)
	}
	payload := strings.Replace(string(raw), `"port":9`, `"port":9,"group":"家庭实验室"`, 1)
	var grouped Spec
	if err := json.Unmarshal([]byte(payload), &grouped); err != nil {
		t.Fatalf("grouped exact input: %v", err)
	}
	if err := grouped.validateWOLJSON([]byte(payload)); err != nil {
		t.Fatalf("grouped spec refused: %v", err)
	}
	for _, bad := range []string{`"group":null`, `"group":""`, `"group":" 名"`, `"group":"名 "`, `"Group":"家庭实验室"`, `"group":"替换","group":"家庭实验室"`} {
		invalid := strings.Replace(payload, `"group":"家庭实验室"`, bad, 1)
		if err := json.Unmarshal([]byte(invalid), &Spec{}); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	saveWOL(t, g, p, grouped)
	path := g.path
	g.Close()
	g2, err := OpenWithWOLAdapter(path, OpenOptions{}, f)
	if err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	if len(g2.state.Services) != 1 {
		t.Fatal("missing persisted device")
	}
	out, err := json.Marshal(g2.state.Services[0])
	if err != nil || !strings.Contains(string(out), `"group":"家庭实验室"`) {
		t.Fatalf("group missing after reopen: %s %v", out, err)
	}
	if f.interfaces.Load() != 0 || f.prepares.Load() != 0 || f.writes.Load() != 0 {
		t.Fatal("passive grouping called network adapter")
	}
	if strings.Contains(string(raw), `"group"`) || digest(wolSpec()) == digest(grouped) {
		t.Fatal("legacy shape or approval digest changed unexpectedly")
	}
}
