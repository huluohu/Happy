//go:build linux

package core

import (
	"context"
	"happy.local/happy/internal/terminalmanager"
	"strings"
	"testing"
	"time"
)

func TestIndependentDeviceTerminalSchemaUnionAndSynchronousRevocation(t *testing.T) {
	for _, terminalFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "31_then_32", false: "32_then_terminal"}[terminalFirst], func(t *testing.T) {
			g, owner := devicePendingGateway(t)
			m, e := terminalmanager.New([]terminalmanager.Profile{{Name: "upper", Executable: "/usr/bin/tr", Args: []string{"a-z", "A-Z"}, Directory: localPrivateDir(t)}}, terminalmanager.Limits{Duration: 10 * time.Second})
			if e != nil {
				t.Fatal(e)
			}
			if e = g.ConfigureTerminal(m); e != nil {
				m.Close()
				t.Fatal(e)
			}
			start := func(p Principal, key string) *terminalmanager.Session {
				t.Helper()
				state, e := g.TerminalStatus(p)
				if e != nil {
					t.Fatal(e)
				}
				r, e := g.PreviewTerminal(p, TerminalDraft{Operation: terminalStartOperation, Profile: "upper", Version: state.Version, Rows: 24, Cols: 80})
				if e != nil {
					t.Fatal(e)
				}
				j, e := g.ExecuteTerminal(p, r.ID, r.Digest, "k-"+strings.Repeat(key, 32))
				if e != nil || j.Status != "succeeded" {
					t.Fatal(j, e)
				}
				ticket, e := g.IssueTerminalTicket(p, r.SessionID)
				if e != nil {
					t.Fatal(e)
				}
				s, e := g.AttachTerminal(p, ticket.Token)
				if e != nil {
					t.Fatal(e)
				}
				return s
			}
			var primary *terminalmanager.Session
			if terminalFirst {
				primary = start(owner, "1")
				if g.state.Schema != 31 {
					t.Fatalf("expected schema31 before grant, got %d", g.state.Schema)
				}
			}
			ready, key, id := deviceReadyPending(t, g)
			approval, e := g.PreviewDeviceAuthorization(owner, ready.Code, g.now().UTC().Add(time.Hour))
			if e != nil {
				t.Fatal(e)
			}
			j, e := g.ExecuteDeviceChange(owner, approval.ID, "k-"+strings.Repeat("2", 32))
			if e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			device := deviceSignIn(t, g, key, id, 2)
			if primary == nil {
				primary = start(owner, "1")
			}
			borrowed := start(device, "3")
			if g.state.Schema != 32 {
				t.Fatalf("mixed schema downgraded: %d", g.state.Schema)
			}
			disk, e := load(g.path)
			if e != nil || disk.Terminal == nil || len(disk.Terminal.Records) != 2 || disk.DeviceAuthorizations == nil || len(disk.DeviceAuthorizations.Records) != 1 {
				t.Fatal("mixed private state lost on durable reload", e)
			}
			copied := clone(disk)
			if copied.Terminal == nil || len(copied.Terminal.Records) != 2 || copied.DeviceAuthorizations == nil {
				t.Fatal("clone dropped module custody")
			}
			revoke, e := g.PreviewDeviceRevocation(owner, approval.DeviceID)
			if e != nil {
				t.Fatal(e)
			}
			j, e = g.ExecuteDeviceChange(owner, revoke.ID, "k-"+strings.Repeat("4", 32))
			if e != nil || j.Status != "succeeded" {
				t.Fatal(j, e)
			}
			if !borrowed.Exited() {
				t.Fatal("device revocation returned before borrowed terminal process exit")
			}
			if e = borrowed.Input([]byte("late\n")); e == nil {
				t.Fatal("revoked terminal still accepts input")
			}
			if primary.Exited() || g.CheckPrincipal(owner) != nil {
				t.Fatal("revoking device canceled unrelated primary session")
			}
			if e = primary.Input([]byte("primary\n")); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var output string
			for !strings.Contains(output, "PRIMARY") {
				b, e := primary.Read(ctx)
				if e != nil {
					t.Fatal(e)
				}
				output += string(b)
			}
			disk, e = load(g.path)
			if e != nil || disk.Schema != 32 || disk.Terminal == nil || !disk.DeviceAuthorizations.Records[0].Revoked {
				t.Fatal("revoke lost mixed state", e)
			}
		})
	}
}
