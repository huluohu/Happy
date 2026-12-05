// Generates frontend contract fixtures from actual exported Go wire types.
// It does not open listeners, install identities or represent a real account.
package main

import (
	"encoding/json"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/waf"
	"os"
	"strings"
	"time"
)

func main() {
	p := waf.Policy{Version: "coraza-typed-v1", Mode: "detect", Rules: []waf.Rule{{ID: 1001, Phase: 2, Variable: "ARGS", Operator: "detectSQLi"}}, Exceptions: []waf.Exception{{Method: "POST", Path: "/exact", RuleIDs: []int{1001}, Reason: "specific endpoint"}}, MaxRequestBytes: 65536, MaxResponseBytes: 65536, MaxHeaderBytes: 8192, MaxConcurrent: 4, TimeoutMillis: 1000}
	dg, _ := waf.DigestPolicy(p)
	s := core.Spec{Name: "protected-http", Kind: "http", Listen: "127.0.0.1:18080", Target: "127.0.0.1:19090", Enabled: true}
	expiry := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	v := core.WAFView{Service: s.Name, Version: 7, Enabled: true, Status: "active", Digest: dg, Engine: waf.EngineVersion, Revision: 7, LedgerRemaining: 16, HistoryLimit: 8, Versions: []core.WAFVersionView{{Revision: 7, Digest: dg, SpecDigest: strings.Repeat("f", 64), Policy: p}}, Requests: 1, Last: waf.Result{Digest: dg, Mode: p.Mode, Matches: []waf.Match{{RuleID: 1001, Phase: 2}}}}
	plan := core.WAFPlan{Plan: core.Plan{ID: strings.Repeat("2", 48), Actor: strings.Repeat("e", 64), Operation: "http.waf", IdentityVersion: 3, Version: 7, Before: &s, After: s, Expires: expiry, Digest: strings.Repeat("c", 64)}, WAF: core.WAFReview{Service: s.Name, Enabled: true, Digest: dg, Engine: waf.EngineVersion, Mode: p.Mode, Rules: 1, Exceptions: 1, SpecDigest: strings.Repeat("f", 64), Policy: p}}
	stage := core.WAFStagePublic{ID: strings.Repeat("1", 48), Service: s.Name, Digest: dg, Version: 7, Expires: expiry}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"policy": p, "view": v, "plan": plan, "stage": stage})
}
