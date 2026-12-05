//go:build linux

package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/terminalmanager"
	"strings"
	"testing"
	"time"
)

func terminalFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	m, e := terminalmanager.New([]terminalmanager.Profile{{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: localPrivateDir(t)}}, terminalmanager.Limits{Duration: 3 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.ConfigureTerminal(m); e != nil {
		m.Close()
		t.Fatal(e)
	}
	return g, p
}
func TestTerminalApprovedNativePTYOriginalTicketAndRevocation(t *testing.T) {
	g, p := terminalFixture(t)
	plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: "terminal.start", Profile: "upper", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("1", 32))
	if e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	receipt, e := g.TerminalReceipt(p, plan.ID, plan.Digest)
	if e != nil || receipt.ID != job.ID || receipt.Key != "" {
		t.Fatal(receipt, e)
	}
	ticket, e := g.IssueTerminalTicket(p, plan.SessionID)
	if e != nil {
		t.Fatal(e)
	}
	s, e := g.AttachTerminal(p, ticket.Token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.AttachTerminal(p, ticket.Token); e == nil {
		t.Fatal("ticket replay accepted")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if e = s.Input([]byte("owned-formal-terminal\n")); e != nil {
		t.Fatal(e)
	}
	var out []byte
	for !bytes.Contains(out, []byte("OWNED-FORMAL-TERMINAL")) {
		b, e := s.Read(ctx)
		if e != nil {
			t.Fatal(e)
		}
		out = append(out, b...)
	}
	g.RevokeAccountSession(p)
	if !s.Exited() {
		t.Fatal("revocation returned before process exit")
	}
	if e = s.Input([]byte("late")); e == nil {
		t.Fatal("revoked input accepted")
	}
}
func TestTerminalDisabledAndUnissuedOwnerCannotStart(t *testing.T) {
	g, p := credentialGateway(t)
	if _, e := g.PreviewTerminal(p, TerminalDraft{Operation: "terminal.start", Profile: "upper", Rows: 24, Cols: 80}); e == nil {
		t.Fatal("disabled terminal accepted")
	}
}

func TestTerminalFiniteOutputWaitsForSingleAttach(t *testing.T) {
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	m, e := terminalmanager.New([]terminalmanager.Profile{{Name: "report", Executable: "/usr/bin/printf", Args: []string{"owned-final-command-report\n"}, Directory: localPrivateDir(t)}}, terminalmanager.Limits{Duration: 2 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.ConfigureTerminal(m); e != nil {
		m.Close()
		t.Fatal(e)
	}
	plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "report", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("2", 32)); e != nil {
		t.Fatal(e)
	}
	time.Sleep(120 * time.Millisecond)
	status, e := g.TerminalStatus(p)
	if e != nil || len(status.Sessions) != 1 || status.Sessions[0].Runtime != "ready" {
		t.Fatal("finite output not advertised attachable", status, e)
	}
	dto, _ := json.Marshal(status)
	t.Logf("actual terminal status DTO: %s", dto)
	ticket, e := g.IssueTerminalTicket(p, plan.SessionID)
	if e != nil {
		t.Fatal("ended output inaccessible before attach expiry", e)
	}
	s, e := g.AttachTerminal(p, ticket.Token)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, e := s.Read(ctx)
	if e != nil || !bytes.Contains(b, []byte("owned-final-command-report")) {
		t.Fatal("final command output lost", string(b), e)
	}
}

func TestTerminalPendingAndReadyFaultsNeverLeaveLiveProcess(t *testing.T) {
	for _, point := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("save-%d-after-%v", point, after), func(t *testing.T) {
				g, p := terminalFixture(t)
				plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: point, after: after}
				j, e := g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("3", 32))
				if e == nil || e.Error() != "outcome_unknown" || j.Status != "unknown" {
					t.Fatal(j, e)
				}
				g.mu.Lock()
				blocked := g.state.WriteBlocked
				r := g.terminal.runs[plan.SessionID]
				g.mu.Unlock()
				if !blocked || r != nil && !r.session.Exited() {
					t.Fatal("uncertain acceptance retained process")
				}
				if _, e = g.IssueTerminalTicket(p, plan.SessionID); e == nil {
					t.Fatal("ticket minted after uncertain persistence")
				}
			})
		}
	}
}
func TestTerminalStoppedAndReopenedStateNeverRestarts(t *testing.T) {
	g, p := terminalFixture(t)
	plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("4", 32))
	if e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	newOwner, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "terminal-reopen")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(newOwner); e != nil {
		t.Fatal(e)
	}
	status, e := reopened.TerminalStatus(newOwner)
	if e != nil || status.Available || len(status.Sessions) != 1 || status.Sessions[0].Runtime != "restart_locked" {
		t.Fatal(status, e)
	}
	receipt, e := reopened.TerminalReceipt(newOwner, plan.ID, plan.Digest)
	if e != nil || receipt.ID != job.ID || receipt.Status != "succeeded" {
		t.Fatal(receipt, e)
	}
	if _, e = reopened.IssueTerminalTicket(newOwner, plan.SessionID); e == nil {
		t.Fatal("restart minted live ticket")
	}
}
func TestTerminalMissingFeatureFieldAndUnknownSchemaRemainRejected(t *testing.T) {
	s := diskState{Schema: terminalFeatureSchema}
	if e := validateTerminalState(s); e == nil {
		t.Fatal("missing schema31 feature silently accepted")
	}
	for _, schema := range []int{0, 13, 14, 15, 29, 30, 32} {
		s := diskState{Schema: schema, Terminal: &terminalDisk{Version: 1, Records: []terminalRecord{}}}
		raiseStateFeatureSchema(&s)
		if s.Schema != schema {
			t.Fatal("unknown schema promoted", schema, s.Schema)
		}
	}
}

func TestTerminalPublicReceiptProjectionMatchesState(t *testing.T) {
	g, p := terminalFixture(t)
	plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	job, e := g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("5", 32))
	if e != nil {
		t.Fatal(e)
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = json.Marshal(state); e != nil {
		t.Fatal("public state not encodable", e)
	}
	for _, j := range state.Jobs {
		if j.ID == job.ID && (j.Actor != job.Actor || j.Operation != job.Operation) {
			t.Fatal("different public actor identity")
		}
	}
	receipt, e := g.TerminalReceipt(p, plan.ID, plan.Digest)
	if e != nil || receipt.Actor != job.Actor || !strings.HasPrefix(job.Actor, "actor-") || len(job.Actor) != 30 {
		t.Fatal("public receipt identity mismatch", e)
	}
}

func TestTerminalDifferentIssuedSessionCannotUseApprovalOrTicket(t *testing.T) {
	g, p := terminalFixture(t)
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "terminal-other-issued-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	review, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	key := "k-" + strings.Repeat("e", 32)
	if _, e = g.ExecuteTerminal(other, review.ID, review.Digest, key); e == nil {
		t.Fatal("other session executed approval")
	}
	if _, e = g.ExecuteTerminal(p, review.ID, review.Digest, key); e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueTerminalTicket(other, review.SessionID); e == nil {
		t.Fatal("other session minted ticket")
	}
	ticket, e := g.IssueTerminalTicket(p, review.SessionID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.AttachTerminal(other, ticket.Token); e == nil {
		t.Fatal("other session stole ticket")
	}
	session, e := g.AttachTerminal(p, ticket.Token)
	if e != nil {
		t.Fatal("invalid attach consumed original ticket", e)
	}
	session.Close()
}

func TestTerminalDraftClosedDecoderRejectsShapeAndNull(t *testing.T) {
	valid := `{"operation":"terminal.start","profile":"upper","sessionId":"","version":0,"rows":24,"cols":80}`
	cases := []string{`null`, strings.Replace(valid, `"rows":24`, `"rows":null`, 1), strings.Replace(valid, `"rows":24`, `"Rows":24`, 1), strings.Replace(valid, `"rows":24`, `"rows":24,"rows":24`, 1), strings.Replace(valid, `,"cols":80`, "", 1), strings.Replace(valid, `"cols":80`, `"cols":80,"argv":[]`, 1)}
	for _, raw := range cases {
		var draft TerminalDraft
		if json.Unmarshal([]byte(raw), &draft) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestTerminalTicketNonUTCClockHasUTCWireExpiry(t *testing.T) {
	g, p := terminalFixture(t)
	g.mu.Lock()
	clock := g.now
	g.now = func() time.Time { return clock().In(time.FixedZone("owned-plus08", 8*60*60)) }
	g.mu.Unlock()
	plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("7", 32)); e != nil {
		t.Fatal(e)
	}
	ticket, e := g.IssueTerminalTicket(p, plan.SessionID)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	deadline := g.terminal.runs[plan.SessionID].attachBy
	g.mu.Unlock()
	if !ticket.Expires.Equal(deadline) {
		t.Fatal("deadline instant changed")
	}
	raw, e := json.Marshal(struct {
		Expires time.Time `json:"expires"`
	}{ticket.Expires})
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("public expiry only: %s", raw)
	if !strings.HasSuffix(string(raw), "Z\"}") {
		t.Fatal("ticket expiry wire is not UTC; ticket token intentionally omitted")
	}
}
