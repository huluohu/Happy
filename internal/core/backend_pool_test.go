package core

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func poolJSONSpec(t *testing.T, policy string) Spec {
	t.Helper()
	var s Spec
	raw := `{"name":"pool-test","kind":"http","listen":"127.0.0.1:18080","target":"127.0.0.1:19090","backendPool":` + policy + `}`
	if e := json.Unmarshal([]byte(raw), &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestBackendPoolRejectsInvalidPolicy(t *testing.T) {
	for _, p := range []string{
		`{"mode":"automatic","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`,
		`{"mode":"priority","healthPath":"https://evil.test/","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`,
		`{"mode":"priority","healthPath":"/health","intervalSeconds":0,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`,
		`{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19090"}]}`,
		`{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"169.254.169.254:19091"}]}`,
		`{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"[::1]:19091"}]}`,
	} {
		if e := validate(poolJSONSpec(t, p)); e == nil {
			t.Errorf("ignored unsafe pool %s", p)
		}
	}
}
func TestBackendPoolDigestAndCopyOwnAllMembers(t *testing.T) {
	s := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`)
	changed := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19092"}]}`)
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
	if digest(s) == digest(changed) {
		t.Fatal("secondary target missing from approval digest")
	}
	raw, _ := json.Marshal(copySpec(s))
	var got map[string]any
	json.Unmarshal(raw, &got)
	if got["backendPool"] == nil {
		t.Fatal("copy dropped approved pool")
	}
}

func TestBackendPoolSecondaryManagementAndChains(t *testing.T) {
	g, p, _ := accessGateway(t)
	s := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:16666"}]}`)
	g.managementPort = 16666
	if _, e := g.Preview(p, s); e == nil {
		t.Error("secondary management target accepted")
	}
	s.BackendPool.Targets[0].Target = "127.0.0.1:19091"
	s.Enabled = true
	bridge := Spec{Name: "intermediary", Listen: "127.0.0.1:19091", Target: "127.0.0.1:16666", Enabled: true}
	if e := validatePrivateManagementChains([]Spec{s, bridge}, 16666); e == nil {
		t.Error("secondary intermediary reached management")
	}
	bridge.Target = s.Listen
	if e := validateServices([]Spec{s, bridge}); e == nil {
		t.Error("secondary cycle accepted")
	}
}
func TestBackendPoolPrimaryChangeRequiresStop(t *testing.T) {
	a := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`)
	b := copySpec(a)
	b.Target = "127.0.0.1:19092"
	if !networkChanged(a, b) {
		t.Fatal("primary changed inside unchanged active pool")
	}
	b = copySpec(a)
	b.BackendPool.Targets[0].Target = "127.0.0.1:19093"
	if a.BackendPool.Targets[0].Target != "127.0.0.1:19091" {
		t.Fatal("copy aliases targets")
	}
	if !networkChanged(a, b) {
		t.Fatal("secondary changed active pool")
	}
}
func TestBackendPoolSecondaryDNSObservedAndSchema12(t *testing.T) {
	g, p, _ := accessGateway(t)
	peer := newBackendDNSPeer(t)
	s := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"UPSTREAM.TEST.:19091","backendDNS":{"resolver":"`+peer.conn.LocalAddr().String()+`","addresses":["169.254.169.254"]}}]}`)
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	target := plan.After.BackendPool.Targets[0]
	if target.Target != "upstream.test:19091" || len(target.BackendDNS.Addresses) != 1 || target.BackendDNS.Addresses[0] != "127.0.0.1" {
		t.Fatal(target)
	}
	j, e := g.Execute(p, plan.ID, "pool-save-disabled")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	state, _ := g.Snapshot(p)
	if state.Schema != 12 {
		t.Fatal("pool schema", state.Schema)
	}
	s = plan.After
	s.BackendPool = nil
	next, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e = g.Execute(p, next.ID, "pool-remove-disabled")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	state, _ = g.Snapshot(p)
	if state.Schema != 12 {
		t.Fatal("history lost schema12", state.Schema)
	}
	if bad := clone(g.state); func() bool { bad.Schema = 11; return validFrontendTLSPolicies(bad) }() {
		t.Fatal("schema11 silently contains pool history")
	}
}

func TestBackendPoolExactShapeBounds(t *testing.T) {
	base := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"127.0.0.1:19091"}]}`)
	for _, count := range []int{0, 1, 2, 3, 4} {
		s := copySpec(base)
		s.BackendPool.Targets = make([]BackendTarget, count)
		for i := range s.BackendPool.Targets {
			s.BackendPool.Targets[i].Target = fmt.Sprintf("127.0.0.1:%d", 19091+i)
		}
		e := validateBackendPool(s)
		if (e == nil) != (count >= 1 && count <= 3) {
			t.Fatalf("secondary count %d: %v", count, e)
		}
	}
	for _, interval := range []int{1, 2, 60, 61} {
		s := copySpec(base)
		s.BackendPool.IntervalSeconds = interval
		if (validateBackendPool(s) == nil) != (interval >= 2 && interval <= 60) {
			t.Fatal("interval", interval)
		}
	}
	for _, timeout := range []int{99, 100, 1000, 1001} {
		s := copySpec(base)
		s.BackendPool.TimeoutMillis = timeout
		if (validateBackendPool(s) == nil) != (timeout >= 100 && timeout <= 1000) {
			t.Fatal("timeout", timeout)
		}
	}
	for _, n := range []int{1, 256, 257} {
		s := copySpec(base)
		s.BackendPool.HealthPath = "/" + strings.Repeat("a", n-1)
		if (validateBackendPool(s) == nil) != (n <= 256) {
			t.Fatal("path length", n)
		}
	}
}

func TestBackendPoolTLSIdentityNeverBorrowsPrimaryOrCNAME(t *testing.T) {
	s := poolJSONSpec(t, `{"mode":"priority","healthPath":"/health","intervalSeconds":2,"timeoutMillis":100,"targets":[{"target":"secondary.test:19091","backendDNS":{"resolver":"127.0.0.1:19053","addresses":["127.0.0.1"],"cnameChain":["alias.test"]}}]}`)
	s.UpstreamScheme = "https"
	s.Target = "primary.test:19090"
	s.TLSServerName = "primary-override.test"
	specs := backendSpecs(s)
	config, e := upstreamTLSConfig(specs[1])
	if e != nil {
		t.Fatal(e)
	}
	if config.ServerName != "secondary.test" {
		t.Fatal("borrowed TLS identity", config.ServerName)
	}
	s.BackendPool.Targets[0].BackendDNS = nil
	s.BackendPool.Targets[0].Target = "127.0.0.1:19091"
	s.BackendPool.Targets[0].TLSServerName = "secondary-override.test"
	config, e = upstreamTLSConfig(backendSpecs(s)[1])
	if e != nil || config.ServerName != "secondary-override.test" {
		t.Fatal(config, e)
	}
}
