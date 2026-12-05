package dockermanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDockerManagerStatsBindOneExactRunningContainerAndHideUnknowns(t *testing.T) {
	for _, mode := range []string{"normal", "stopped", "changed", "different-id", "duplicate", "missing"} {
		t.Run(mode, func(t *testing.T) {
			f := newEngineFixture(t)
			f.running = mode != "stopped"
			f.stats = func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.RawQuery != "stream=false&one-shot=false" {
					t.Errorf("unexpected stats route: %s %s", r.Method, r.URL)
				}
				id := strings.Repeat("a", 64)
				if mode == "different-id" {
					id = strings.Repeat("b", 64)
				}
				sample := time.Now().UTC().Format(time.RFC3339Nano)
				if mode == "duplicate" {
					fmt.Fprintf(w, `{"id":%q,"read":%q,"memory_stats":{"usage":1,"usage":2,"limit":50}}`, id, sample)
					return
				}
				obj := map[string]any{"id": id, "read": sample, "name": "/must-not-leak", "memory_stats": map[string]any{"usage": 100, "limit": 1000, "stats": map[string]any{"arbitrary": 77}}, "pids_stats": map[string]any{"current": 2}, "networks": map[string]any{"private-name": map[string]any{}}}
				if mode == "missing" {
					obj["memory_stats"] = map[string]any{}
					obj["pids_stats"] = map[string]any{}
				}
				_ = json.NewEncoder(w).Encode(obj)
				if mode == "changed" {
					f.mu.Lock()
					f.running = false
					f.mu.Unlock()
				}
			}
			m, e := Open(f.config, f.tls)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			got, e := m.ResourceSample(t.Context(), "owned-container")
			if mode == "normal" || mode == "missing" {
				if e != nil || got.Target != "owned-container" || got.SampledAt.IsZero() {
					t.Fatal(got, e)
				}
				data, _ := json.Marshal(got)
				if strings.Contains(string(data), "must-not-leak") || strings.Contains(string(data), "private-name") {
					t.Fatal("raw metadata leaked")
				}
				if mode == "normal" && (got.MemoryUsageBytes == nil || *got.MemoryUsageBytes != 100 || got.MemoryLimitBytes == nil || *got.MemoryLimitBytes != 1000 || got.PIDs == nil || *got.PIDs != 2) {
					t.Fatal("wrong projected counters", got)
				}
				if mode == "missing" && (got.MemoryUsageBytes != nil || got.MemoryLimitBytes != nil || got.PIDs != nil) {
					t.Fatal("missing counters fabricated", got)
				}
			} else if e == nil {
				t.Fatal("invalid sample accepted", mode, got)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			n := 0
			for _, p := range f.paths {
				if strings.Contains(p, "/stats?") {
					n++
				}
				if !strings.HasPrefix(p, "GET ") {
					t.Fatal("stats operation emitted a mutation", p)
				}
			}
			if (mode == "stopped" && n != 0) || (mode != "stopped" && n != 1) {
				t.Fatal("unexpected stats dispatch count", n)
			}
		})
	}
}

func TestDockerCPUProjectionDistinguishesIdleAndUnavailable(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, clock string
		expected                   string
	}{
		{"multi-core percentage", "1000", "1750", "", "15000"},
		{"idle", "1500", "1500", "", "0"},
		{"container counter reset", "1500", "1000", "", ""},
		{"invalid negative counter", "1000", "-2", "", ""},
		{"greater than host delta", "1000", "4001", "", ""},
		{"no baseline clock", "1000", "1500", "missing", ""},
		{"old baseline", "1000", "1500", "old", ""},
		{"clock reversed", "1000", "1500", "reversed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := strings.Repeat("a", 64)
			now := time.Now().UTC()
			prev := now.Add(-time.Second)
			switch tc.clock {
			case "missing":
				prev = time.Time{}
			case "old":
				prev = now.Add(-time.Minute)
			case "reversed":
				prev = now.Add(time.Second)
			}
			raw := fmt.Appendf(nil, `{"id":%q,"read":%q,"preread":%q,
			  "cpu_stats":{"online_cpus":4,"system_cpu_usage":6000,"cpu_usage":{"total_usage":%s}},
			  "precpu_stats":{"online_cpus":4,"system_cpu_usage":4000,"cpu_usage":{"total_usage":%s}}}`,
				id, now.Format(time.RFC3339Nano), prev.Format(time.RFC3339Nano), tc.after, tc.before)
			out, err := decodeResourceSample(raw, Snapshot{ContainerID: id}, now)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			b, _ := json.Marshal(out)
			_ = json.Unmarshal(b, &fields)
			if got := string(fields["cpuPercentHundredths"]); got != tc.expected {
				t.Fatalf("wanted CPU %q, got %q", tc.expected, got)
			}
		})
	}
}

func TestDockerResourceSampleProjectsOnlyFiniteEngineHealthState(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		value      any
	}{
		{"not reported", "", nil},
		{"none", "", map[string]any{"Status": "none"}},
		{"malformed", "", "healthy"},
		{"unknown", "", map[string]any{"Status": "passed-with-secret"}},
		{"unhealthy", `"unhealthy"`, map[string]any{"Status": "unhealthy", "FailingStreak": 3, "Log": []any{map[string]any{"Output": "engine-health-private-fixture"}}}},
		{"healthy", `"healthy"`, map[string]any{"Status": "healthy"}},
		{"starting", `"starting"`, map[string]any{"Status": "starting"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEngineFixture(t)
			f.running, f.health = true, tc.value
			f.stats = func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"id":%q,"read":%q}`, strings.Repeat("a", 64), time.Now().UTC().Format(time.RFC3339Nano))
			}
			m, err := Open(f.config, f.tls)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(t.Context())
			out, err := m.ResourceSample(t.Context(), "owned-container")
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(out)
			var fields map[string]json.RawMessage
			if err != nil || json.Unmarshal(body, &fields) != nil || string(fields["healthStatus"]) != tc.want ||
				strings.Contains(string(body), "engine-health-private-fixture") {
				t.Fatalf("health or raw data projection = %q, want %q", body, tc.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.paths) != 5 || f.posts != 0 {
				t.Fatal("health sent new requests or mutated Engine")
			}
		})
	}
}

func TestDockerResourceNetworkTotalsProjectOnlyCompleteBrowserSafeCounters(t *testing.T) {
	for _, tc := range []struct{ label, field, rx, tx string }{
		{"separate interfaces", `{"private-eth0":{"rx_bytes":800,"tx_bytes":94,"rx_packets":4},"veth-private-02":{"rx_bytes":204,"tx_bytes":35}}`, "1004", "129"},
		{"measured idle", `{"interface":{"rx_bytes":0,"tx_bytes":0}}`, "0", "0"},
		{"not reported", `null`, "", ""},
		{"empty", `{}`, "", ""},
		{"partial interface", `{"eth0":{"rx_bytes":5,"tx_bytes":1},"eth1":{"rx_bytes":1}}`, "", ""},
		{"not a mapping", `[]`, "", ""},
		{"bad field", `{"eth0":{"rx_bytes":"5","tx_bytes":1}}`, "", ""},
		{"negative", `{"eth0":{"rx_bytes":-1,"tx_bytes":1}}`, "", ""},
		{"too large", `{"eth0":{"rx_bytes":9007199254740992,"tx_bytes":1}}`, "", ""},
		{"sum too large", `{"eth0":{"rx_bytes":9007199254740991,"tx_bytes":1},"eth1":{"rx_bytes":1,"tx_bytes":1}}`, "", ""},
		{"max exact", `{"eth0":{"rx_bytes":9007199254740991,"tx_bytes":9007199254740991}}`, "9007199254740991", "9007199254740991"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			id := strings.Repeat("a", 64)
			now := time.Now().UTC()
			raw := fmt.Appendf(nil, `{"id":%q,"read":%q,"networks":%s,"pids_stats":{"current":3}}`, id, now.Format(time.RFC3339Nano), tc.field)
			out, err := decodeResourceSample(raw, Snapshot{ContainerID: id}, now)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(out)
			var fields map[string]json.RawMessage
			if err != nil || json.Unmarshal(body, &fields) != nil ||
				string(fields["networkRxBytes"]) != tc.rx || string(fields["networkTxBytes"]) != tc.tx ||
				string(fields["pids"]) != "3" || strings.Contains(string(body), "private-") || strings.Contains(string(body), "rx_packets") {
				t.Fatalf("got %s, want network rx %q tx %q", body, tc.rx, tc.tx)
			}
		})
	}
}

func TestDockerResourceNetworkInterfaceBound(t *testing.T) {
	interfaces := map[string]any{}
	for n := 1; n <= 65; n++ {
		interfaces[fmt.Sprintf("private-%d", n)] = map[string]any{
			"rx_bytes": json.Number("1"), "tx_bytes": json.Number("2"),
		}
	}
	if rx, tx := projectNetworkBytes(interfaces); rx != nil || tx != nil {
		t.Fatal("oversized interface map returned a partial total")
	}
	delete(interfaces, "private-65")
	rx, tx := projectNetworkBytes(interfaces)
	if rx == nil || tx == nil || *rx != 64 || *tx != 128 {
		t.Fatal("complete interface map at the bound was not aggregated")
	}
}

func TestDockerResourceBlockIOReportsOnlyCompleteTotals(t *testing.T) {
	for _, tc := range []struct{ label, field, read, write string }{
		{"multiple devices plus cgroup v1 accounting", `{"io_service_bytes_recursive":[{"major":8,"minor":0,"op":"Read","value":134},{"major":8,"minor":0,"op":"Write","value":82},{"major":8,"minor":0,"op":"Total","value":216},{"major":8,"minor":0,"op":"Sync","value":216},{"major":252,"minor":1,"op":"read","value":66},{"major":252,"minor":1,"op":"write","value":0}],"io_serviced_recursive":[{"op":"private-trace"}]}`, "200", "82"},
		{"explicit zero with omitted device number fields", `{"io_service_bytes_recursive":[{"op":"Read","value":0},{"op":"Write","value":0}]}`, "0", "0"},
		{"missing", `{}`, "", ""},
		{"empty", `{"io_service_bytes_recursive":[]}`, "", ""},
		{"partial", `{"io_service_bytes_recursive":[{"major":8,"op":"read","value":3}]}`, "", ""},
		{"cross-device halves", `{"io_service_bytes_recursive":[{"major":8,"op":"read","value":3},{"major":9,"op":"write","value":0}]}`, "", ""},
		{"duplicates", `{"io_service_bytes_recursive":[{"major":8,"op":"Read","value":3},{"major":8,"op":"read","value":3},{"major":8,"op":"write","value":4}]}`, "", ""},
		{"non-integral", `{"io_service_bytes_recursive":[{"op":"read","value":0.5},{"op":"write","value":0}]}`, "", ""},
		{"negative", `{"io_service_bytes_recursive":[{"op":"read","value":-1},{"op":"write","value":0}]}`, "", ""},
		{"unknown op", `{"io_service_bytes_recursive":[{"op":"Erase","value":14},{"op":"read","value":1},{"op":"write","value":0}]}`, "", ""},
		{"overflow", `{"io_service_bytes_recursive":[{"op":"read","value":9007199254740991},{"op":"write","value":0},{"major":1,"op":"read","value":1},{"major":1,"op":"write","value":0}]}`, "", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			id := strings.Repeat("a", 64)
			now := time.Now().UTC()
			raw := fmt.Appendf(nil, `{"id":%q,"read":%q,"blkio_stats":%s,"pids_stats":{"current":3}}`, id, now.Format(time.RFC3339Nano), tc.field)
			out, err := decodeResourceSample(raw, Snapshot{ContainerID: id}, now)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(out)
			var fields map[string]json.RawMessage
			if err != nil || json.Unmarshal(body, &fields) != nil || string(fields["blockReadBytes"]) != tc.read ||
				string(fields["blockWriteBytes"]) != tc.write || string(fields["pids"]) != "3" ||
				strings.Contains(string(body), "major") || strings.Contains(string(body), "private-trace") {
				t.Fatalf("got %s, want block read %q write %q", body, tc.read, tc.write)
			}
		})
	}
}
