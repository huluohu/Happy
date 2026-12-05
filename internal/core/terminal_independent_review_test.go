//go:build linux

package core

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestIndependentTerminalAuthorityExpiresAcrossSave(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p := terminalFixture(t)
			plan, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Rows: 24, Cols: 80})
			if e != nil {
				t.Fatal(e)
			}
			g.mu.Lock()
			g.writer = &authExpiryWriter{base: g.writer, expireAt: at, expire: func() { future := p.authority.expires.Add(time.Second); g.now = func() time.Time { return future } }}
			g.mu.Unlock()
			job, e := g.ExecuteTerminal(p, plan.ID, plan.Digest, "k-"+strings.Repeat("b", 32))
			if e == nil || e.Error() != "outcome_unknown" || job.Status != "unknown" {
				t.Fatal(job, e)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if !g.state.WriteBlocked {
				t.Fatal("expired persistence window not fenced")
			}
			if r := g.terminal.runs[plan.SessionID]; r != nil && !r.session.Exited() {
				t.Fatal("expired process still live after return")
			}
		})
	}
}
