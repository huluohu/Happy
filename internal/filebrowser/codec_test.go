package filebrowser

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

type contractCorpus struct {
	JSON []struct {
		Name, Type, Raw string
		Valid           bool
	} `json:"json"`
	Digests []struct {
		Name              string
		Plan              Plan
		Canonical, Digest string
	} `json:"digests"`
}

func readContracts(t *testing.T) contractCorpus {
	t.Helper()
	raw, err := os.ReadFile("testdata/contracts.json")
	if err != nil {
		t.Fatal(err)
	}
	var c contractCorpus
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}
func fixturePlan(t *testing.T) Plan { t.Helper(); return readContracts(t).Digests[0].Plan }
func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func TestClosedFileJSON(t *testing.T) {
	corpus := readContracts(t)
	for _, c := range corpus.JSON {
		t.Run(c.Name, func(t *testing.T) {
			var out any
			switch c.Type {
			case "mutation":
				out = &Mutation{}
			case "reserve":
				out = &ReserveRequest{}
			case "item":
				out = &Item{}
			case "stage":
				out = &Stage{}
			case "snapshot":
				out = &Snapshot{}
			case "plan":
				out = &Plan{}
			case "receipt":
				out = &Receipt{}
			case "initPlan":
				out = &InitPlan{}
			case "limits":
				out = &Limits{}
			case "stageRequest":
				out = &StageRequest{}
			case "planRequest":
				out = &PlanRequest{}
			case "execute":
				out = &ExecuteRequest{}
			case "download":
				out = &DownloadRequest{}
			case "initialize":
				out = &InitializeRequest{}
			case "initPlanRequest":
				out = &InitPlanRequest{}
			case "initExecute":
				out = &InitExecuteRequest{}
			case "cancel":
				out = &CancelResult{}
			case "error":
				out = &ErrorResponse{}

			default:
				t.Fatal(c.Type)
			}
			if e := DecodeExact([]byte(c.Raw), out); (e == nil) != c.Valid {
				t.Fatalf("valid=%v err=%v", c.Valid, e)
			}
		})
	}
	plan := fixturePlan(t)
	item := plan.After
	stageID := *plan.StageID
	stage := Stage{ID: stageID, Name: item.Name, Bytes: 0, SHA256: nil, Status: "reserved", ExpiresAt: plan.ExpiresAt}
	snapshot := Snapshot{Schema: 1, StoreID: plan.StoreID, Version: 0, Blocked: false, Observation: "current", Items: []Item{}, Stages: []Stage{}, Receipts: []Receipt{}, Limits: Limits{FileBytes: 16777216, OwnerFiles: 64, PayloadBytes: 130023424, OwnerReceipts: 256}}
	version := uint64(1)
	receipt := Receipt{ID: "r-" + strings.Repeat("5", 32), PlanID: plan.ID, Operation: plan.Operation, StoreID: plan.StoreID, IdentityVersion: plan.IdentityVersion, StageID: plan.StageID, PlanDigest: plan.Digest, FileID: item.ID, BaseVersion: 0, ResultVersion: &version, Before: nil, After: item, Status: "committed", RecordedAt: plan.ExpiresAt}
	init := InitPlan{ID: strings.Repeat("6", 48), Operation: "files.initialize", Version: 0, IdentityVersion: 7, StoreID: plan.StoreID, SchemaFloor: 19, ExpiresAt: plan.ExpiresAt, Digest: strings.Repeat("7", 64)}
	records := []any{item, stage, snapshot, plan, receipt, init, ReserveRequest{Name: "x", Bytes: 0}, StageRequest{StageID: stageID}, PlanRequest{PlanID: plan.ID}, ExecuteRequest{PlanID: plan.ID, Key: "k-" + strings.Repeat("8", 32)}, DownloadRequest{FileID: item.ID, Revision: 1, SHA256: item.SHA256}, InitializeRequest{Version: 0}, InitPlanRequest{PlanID: init.ID}, InitExecuteRequest{PlanID: init.ID, Key: "k-" + strings.Repeat("8", 32)}, Mutation{Operation: "publish", Version: 0, StageID: stageID}, Mutation{Operation: "trash", Version: 0, FileID: item.ID, Revision: 1}}
	for _, record := range records {
		typ := reflect.TypeOf(record)
		t.Run(typ.Name(), func(t *testing.T) {
			raw := marshal(t, record)
			fresh := func() any { return reflect.New(typ).Interface() }
			if e := DecodeExact(raw, fresh()); e != nil {
				t.Fatalf("valid record: %s: %v", raw, e)
			}
			var obj map[string]json.RawMessage
			if e := json.Unmarshal(raw, &obj); e != nil {
				t.Fatal(e)
			}
			for key := range obj {
				t.Run("required/"+key, func(t *testing.T) {
					var changed map[string]json.RawMessage
					json.Unmarshal(raw, &changed)
					delete(changed, key)
					if e := DecodeExact(marshal(t, changed), fresh()); e == nil {
						t.Fatal("missing field accepted")
					}
				})
				t.Run("case/"+key, func(t *testing.T) {
					var changed map[string]json.RawMessage
					json.Unmarshal(raw, &changed)
					val := changed[key]
					delete(changed, key)
					changed[strings.ToUpper(key)] = val
					if DecodeExact(marshal(t, changed), fresh()) == nil {
						t.Fatal("case alias accepted")
					}
				})
				// Exactly nullable fields survive null, not merely Go zero values.
				if string(obj[key]) != "null" && key != "sha256" && key != "resultVersion" {
					t.Run("null/"+key, func(t *testing.T) {
						var changed map[string]json.RawMessage
						json.Unmarshal(raw, &changed)
						changed[key] = json.RawMessage("null")
						if DecodeExact(marshal(t, changed), fresh()) == nil {
							t.Fatal("null required field accepted")
						}
					})
				}
			}
			obj["privateOwner"] = json.RawMessage(`"never-public"`)
			if DecodeExact(marshal(t, obj), fresh()) == nil {
				t.Fatal("unknown owner accepted")
			}
			if DecodeExact(append(raw, []byte(" {}")...), fresh()) == nil {
				t.Fatal("trailing JSON accepted")
			}
		})
	}
	t.Run("receiver-unchanged", func(t *testing.T) {
		r := ReserveRequest{Name: "sentinel", Bytes: 12}
		prior := r
		for _, raw := range []string{`{"name":"changed","bytes":16777217}`, `{"name":"changed","bytes":0,"Bytes":1}`, `null`, `{"name":"changed"}`} {
			if DecodeExact([]byte(raw), &r) == nil || r != prior {
				t.Fatalf("receiver changed for %s: %#v", raw, r)
			}
		}
	})
	t.Run("unsupported-receiver", func(t *testing.T) {
		var nilRequest *ReserveRequest
		for _, out := range []any{nil, ReserveRequest{}, nilRequest, &struct {
			Name string `json:"name"`
		}{}, new(any), new([]Item)} {
			if DecodeExact([]byte(`{}`), out) == nil {
				t.Fatalf("accepted %T", out)
			}
		}
	})
	for _, c := range []struct{ name, raw string }{
		{"escaped-duplicate", `{"name":"a","\u006eame":"b","bytes":0}`}, {"malformed-utf8", string([]byte{'{', '"', 'n', 'a', 'm', 'e', '"', ':', '"', 255, '"', ',', '"', 'b', 'y', 't', 'e', 's', '"', ':', '0', '}'})},
		{"negative-zero", `{"name":"x","bytes":-0}`}, {"exponent", `{"name":"x","bytes":1e0}`}, {"unknown-body", `{"name":"x","bytes":0,"body":"YQ=="}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if DecodeExact([]byte(c.raw), &ReserveRequest{}) == nil {
				t.Fatal("malformed record accepted")
			}
		})
	}
	t.Run("bounds-control", func(t *testing.T) {
		if DecodeExact(append(bytes.Repeat([]byte(" "), 4096), []byte(`{"version":0}`)...), &InitializeRequest{}) == nil {
			t.Fatal("oversized request accepted")
		}
	})
	t.Run("initialization-namespace", func(t *testing.T) {
		key := "k-" + strings.Repeat("8", 32)
		for _, c := range []struct {
			out any
			raw string
		}{{&PlanRequest{}, `{"planId":"` + init.ID + `"}`}, {&InitPlanRequest{}, `{"planId":"` + plan.ID + `"}`}, {&InitExecuteRequest{}, `{"planId":"` + init.ID + `","key":"` + strings.Repeat("8", 48) + `"}`}, {&ExecuteRequest{}, `{"planId":"` + init.ID + `","key":"` + key + `"}`}} {
			if DecodeExact([]byte(c.raw), c.out) == nil {
				t.Fatal("cross-namespace authority accepted")
			}
		}
	})
}

func TestClosedFileJSONRelationships(t *testing.T) {
	p := fixturePlan(t)
	cases := []struct {
		name string
		edit func(*Plan)
	}{
		{"wrong-digest", func(p *Plan) { p.Digest = strings.Repeat("0", 64) }}, {"publish-before", func(p *Plan) { b := p.After; p.Before = &b }}, {"publish-no-stage", func(p *Plan) { p.StageID = nil }}, {"publish-revision", func(p *Plan) { p.After.Revision = 2 }}, {"publish-trash", func(p *Plan) { p.After.Trashed = true }}, {"unsafe-version", func(p *Plan) { p.Version = 9007199254740992 }}, {"unsafe-identity", func(p *Plan) { p.IdentityVersion = 9007199254740992 }}, {"bad-id", func(p *Plan) { p.ID = strings.Repeat("1", 48) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := p
			c.edit(&q)
			if DecodeExact(marshal(t, q), &Plan{}) == nil {
				t.Fatal("invalid relationship accepted")
			}
		})
	}
	for _, fixture := range readContracts(t).Digests {
		if fixture.Plan.Operation != "trash" && fixture.Plan.Operation != "restore" {
			continue
		}
		q := fixture.Plan
		for _, c := range []struct {
			name string
			edit func(*Plan)
		}{{"metadata", func(p *Plan) { p.After.Name = "other" }}, {"same-revision", func(p *Plan) { p.After.Revision = p.Before.Revision }}, {"no-transition", func(p *Plan) { p.After.Trashed = p.Before.Trashed }}, {"stage", func(p *Plan) { id := "s-" + strings.Repeat("2", 32); p.StageID = &id }}, {"missing-before", func(p *Plan) { p.Before = nil }}} {
			t.Run(fixture.Name+"/"+c.name, func(t *testing.T) {
				bad := q
				c.edit(&bad)
				if DecodeExact(marshal(t, bad), &Plan{}) == nil {
					t.Fatal("invalid transition accepted")
				}
			})
		}
	}
	for _, status := range []string{"reserved", "uploading", "ready", "discarding"} {
		for _, hash := range []*string{nil, ptr(p.After.SHA256), ptr("bad")} {
			t.Run("stage/"+status+"/"+hashLabel(hash), func(t *testing.T) {
				s := Stage{ID: *p.StageID, Name: "x", Bytes: 0, SHA256: hash, Status: status, ExpiresAt: p.ExpiresAt}
				valid := hash == nil && (status != "ready") || hash != nil && *hash == p.After.SHA256 && (status == "ready" || status == "discarding")
				if e := DecodeExact(marshal(t, s), &Stage{}); (e == nil) != valid {
					t.Fatalf("valid=%v err=%v", valid, e)
				}
			})
		}
	}
	// Receipt status/result is independent of current authority and is fully rehashed.
	for _, status := range []string{"committed", "not_applied", "unknown"} {
		for _, result := range []*uint64{nil, ptr(uint64(0)), ptr(uint64(1)), ptr(uint64(2))} {
			t.Run("receipt/"+status+"/"+resultLabel(result), func(t *testing.T) {
				r := Receipt{ID: "r-" + strings.Repeat("5", 32), PlanID: p.ID, Operation: p.Operation, StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, StageID: p.StageID, PlanDigest: p.Digest, FileID: p.After.ID, BaseVersion: 0, ResultVersion: result, Before: p.Before, After: p.After, Status: status, RecordedAt: p.ExpiresAt}
				valid := status == "unknown" && result == nil || status == "committed" && result != nil && *result == 1 || status == "not_applied" && result != nil && *result == 0
				if e := DecodeExact(marshal(t, r), &Receipt{}); (e == nil) != valid {
					t.Fatalf("valid=%v err=%v", valid, e)
				}
				r.FileID = "f-" + strings.Repeat("9", 32)
				if DecodeExact(marshal(t, r), &Receipt{}) == nil {
					t.Fatal("receipt file mismatch accepted")
				}
			})
		}
	}
	t.Run("nested-duplicate", func(t *testing.T) {
		raw := marshal(t, p)
		raw = bytes.Replace(raw, []byte(`"revision":1`), []byte(`"revision":1,"revision":1`), 1)
		if DecodeExact(raw, &Plan{}) == nil {
			t.Fatal("nested duplicate accepted")
		}
	})
	t.Run("utc-time", func(t *testing.T) {
		for _, s := range []string{"2026-11-09T20:00:00+01:00", "not-a-time", "2026-02-30T00:00:00Z", "2026-11-09T20:00:00.1234567890Z"} {
			raw := bytes.Replace(marshal(t, p), []byte(p.ExpiresAt.Format(time.RFC3339Nano)), []byte(s), 1)
			if DecodeExact(raw, &Plan{}) == nil {
				t.Fatalf("invalid UTC time %s", s)
			}
		}
	})
}
func ptr[T any](v T) *T { return &v }
func hashLabel(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}
func resultLabel(s *uint64) string {
	if s == nil {
		return "null"
	}
	return string(rune('0' + *s))
}

func TestClosedFileJSONSnapshotBounds(t *testing.T) {
	p := fixturePlan(t)
	s := Snapshot{Schema: 1, StoreID: p.StoreID, Version: 0, Observation: "current", Items: []Item{}, Stages: []Stage{}, Receipts: []Receipt{}, Limits: Limits{FileBytes: 16777216, OwnerFiles: 64, PayloadBytes: 130023424, OwnerReceipts: 256}}
	for _, c := range []struct {
		name string
		edit func(*Snapshot)
	}{{"null-items", func(s *Snapshot) { s.Items = nil }}, {"null-stages", func(s *Snapshot) { s.Stages = nil }}, {"null-receipts", func(s *Snapshot) { s.Receipts = nil }}, {"wrong-limit", func(s *Snapshot) { s.Limits.OwnerFiles = 65 }}, {"schema", func(s *Snapshot) { s.Schema = 3 }}, {"observation", func(s *Snapshot) { s.Observation = "empty" }}, {"duplicate-name-active-trash", func(s *Snapshot) {
		a := p.After
		b := a
		b.ID = "f-" + strings.Repeat("9", 32)
		b.Name = "É & 文件 😀.TXT"
		b.Trashed = true
		s.Items = []Item{a, b}
	}}, {"duplicate-id", func(s *Snapshot) { a := p.After; b := a; b.Name = "different"; s.Items = []Item{a, b} }}, {"duplicate-stage-name", func(s *Snapshot) {
		s.Items = []Item{p.After}
		s.Stages = []Stage{{ID: *p.StageID, Name: p.After.Name, Bytes: 0, Status: "reserved", ExpiresAt: p.ExpiresAt}}
	}}} {
		t.Run(c.name, func(t *testing.T) {
			bad := s
			c.edit(&bad)
			if DecodeExact(marshal(t, bad), &Snapshot{}) == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
	t.Run("64-and-65-files", func(t *testing.T) {
		for i := 0; i < 65; i++ {
			it := p.After
			it.ID = "f-" + hex.EncodeToString([]byte{byte(i)}) + strings.Repeat("0", 30)
			it.Name = it.ID
			s.Items = append(s.Items, it)
			e := DecodeExact(marshal(t, s), &Snapshot{})
			if (e == nil) != (i < 64) {
				t.Fatalf("items=%d err=%v", i+1, e)
			}
		}
	})
}
func TestFilePlanDigest(t *testing.T) {
	for _, c := range readContracts(t).Digests {
		t.Run(c.Name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(c.Canonical))
			if hex.EncodeToString(sum[:]) != c.Digest {
				t.Fatal("independent canonical fixture hash mismatch")
			}
			got, e := PlanDigest(c.Plan)
			if e != nil || got != c.Digest {
				t.Fatalf("%s != %s: %v", got, c.Digest, e)
			}
			q := c.Plan
			q.ID = "excluded"
			q.ExpiresAt = time.Time{}
			q.Digest = "excluded"
			if got, e = PlanDigest(q); e != nil || got != c.Digest {
				t.Fatal("excluded fields entered digest", e)
			}
			for _, edit := range []func(*Plan){func(p *Plan) { p.IdentityVersion++ }, func(p *Plan) { p.Version++ }, func(p *Plan) { p.StoreID = "fs-" + strings.Repeat("8", 32) }, func(p *Plan) { p.After.Bytes++ }, func(p *Plan) { p.After.Name += "x" }, func(p *Plan) { p.After.SHA256 = strings.Repeat("a", 64) }} {
				q := c.Plan
				edit(&q)
				d, e := PlanDigest(q)
				if e == nil && d == c.Digest {
					t.Fatal("bound change was not detected")
				}
			}
		})
	}
	t.Run("fixture-copies", func(t *testing.T) {
		goRaw, e := os.ReadFile("testdata/contracts.json")
		if e != nil {
			t.Fatal(e)
		}
		tsRaw, e := os.ReadFile("../../web/tests/fixtures/file-browser-contracts.json")
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(goRaw, tsRaw) {
			t.Fatal("Go/TS corpora differ")
		}
	})
}

func TestClosedFileJSONEnvelopeAndArrayBounds(t *testing.T) {
	p := fixturePlan(t)
	t.Run("errors-closed", func(t *testing.T) {
		for _, code := range []string{"unauthorized", "origin_denied", "host_denied", "files_invalid", "files_forbidden", "files_not_found", "files_method", "files_conflict", "files_name_conflict", "files_expired", "files_size", "files_media", "files_range", "files_capacity", "files_busy", "files_storage_unavailable", "files_storage_read_only", "files_storage_uncertain"} {
			if e := DecodeExact(marshal(t, ErrorResponse{Code: code}), &ErrorResponse{}); e != nil {
				t.Fatal(code, e)
			}
		}
		for _, raw := range []string{`{"code":null}`, `{"code":"unknown"}`, `{"code":"files_invalid","message":"path"}`, `{"cancelled":false}`, `{"cancelled":null}`} {
			var out any = &ErrorResponse{}
			if strings.Contains(raw, "cancelled") {
				out = &CancelResult{}
			}
			if DecodeExact([]byte(raw), out) == nil {
				t.Fatal(raw)
			}
		}
	})
	t.Run("response-byte-cap", func(t *testing.T) {
		raw := marshal(t, p)
		raw = append(raw, bytes.Repeat([]byte(" "), MaxIndexBytes-len(raw))...)
		if e := DecodeExact(raw, &Plan{}); e != nil {
			t.Fatal("cap rejected", e)
		}
		if DecodeExact(append(raw, ' '), &Plan{}) == nil {
			t.Fatal("over cap accepted")
		}
		raw = marshal(t, ErrorResponse{Code: "files_invalid"})
		raw = append(raw, bytes.Repeat([]byte(" "), MaxErrorBytes-len(raw))...)
		if e := DecodeExact(raw, &ErrorResponse{}); e != nil {
			t.Fatal(e)
		}
		if DecodeExact(append(raw, ' '), &ErrorResponse{}) == nil {
			t.Fatal("over error cap accepted")
		}
	})
	t.Run("safe-integer-boundary", func(t *testing.T) {
		for _, version := range []uint64{9007199254740991, 9007199254740992} {
			raw := marshal(t, InitializeRequest{Version: version})
			if e := DecodeExact(raw, &InitializeRequest{}); (e == nil) != (version == 9007199254740991) {
				t.Fatal(version, e)
			}
			it := p.After
			it.Revision = version
			if e := DecodeExact(marshal(t, it), &Item{}); (e == nil) != (version == 9007199254740991) {
				t.Fatal(version, e)
			}
		}
	})
	newSnapshot := func() Snapshot {
		return Snapshot{Schema: 1, StoreID: p.StoreID, Observation: "current", Items: []Item{}, Stages: []Stage{}, Receipts: []Receipt{}, Limits: Limits{FileBytes: 16777216, OwnerFiles: 64, PayloadBytes: 130023424, OwnerReceipts: 256}}
	}
	t.Run("stages-two-not-three", func(t *testing.T) {
		s := newSnapshot()
		for i := 0; i < 3; i++ {
			stage := Stage{ID: "s-" + hex.EncodeToString([]byte{byte(i)}) + strings.Repeat("0", 30), Name: "stage" + string(rune('a'+i)), Bytes: 0, Status: "reserved", ExpiresAt: p.ExpiresAt}
			s.Stages = append(s.Stages, stage)
			if e := DecodeExact(marshal(t, s), &Snapshot{}); (e == nil) != (i < 2) {
				t.Fatal(i+1, e)
			}
		}
	})
	t.Run("receipt-256-not-257", func(t *testing.T) {
		s := newSnapshot()
		for i := 0; i < 257; i++ {
			encoded := hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
			r := Receipt{ID: "r-" + encoded + strings.Repeat("0", 28), PlanID: "p-" + encoded + strings.Repeat("0", 28), Operation: p.Operation, StoreID: p.StoreID, IdentityVersion: p.IdentityVersion, StageID: p.StageID, PlanDigest: p.Digest, FileID: p.After.ID, BaseVersion: 0, ResultVersion: nil, Before: nil, After: p.After, Status: "unknown", RecordedAt: p.ExpiresAt}
			s.Receipts = append(s.Receipts, r)
		}
		s.Receipts = s.Receipts[:256]
		if e := DecodeExact(marshal(t, s), &Snapshot{}); e != nil {
			t.Fatal("256 rejected", e)
		}
		s.Receipts = s.Receipts[:257]
		if DecodeExact(marshal(t, s), &Snapshot{}) == nil {
			t.Fatal("257 accepted")
		}
		s.Receipts = s.Receipts[:1]
		s.Receipts[0].StoreID = "fs-" + strings.Repeat("9", 32)
		if DecodeExact(marshal(t, s), &Snapshot{}) == nil {
			t.Fatal("foreign store receipt accepted")
		}
	})
}

func TestClosedFileJSONSnapshotObservationRequiresBlocked(t *testing.T) {
	var baseline Snapshot
	for _, fixture := range readContracts(t).JSON {
		if fixture.Name == "valid-snapshot" {
			if err := DecodeExact([]byte(fixture.Raw), &baseline); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	for _, c := range []struct {
		name, observation string
		blocked, valid    bool
	}{
		{"current-unblocked", "current", false, true},
		{"current-blocked", "current", true, true},
		{"last-verified-unblocked", "last_verified", false, false},
		{"last-verified-blocked", "last_verified", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			input := baseline
			input.Observation = c.observation
			input.Blocked = c.blocked
			receiver := baseline
			err := DecodeExact(marshal(t, input), &receiver)
			if (err == nil) != c.valid {
				t.Fatalf("observation=%q blocked=%v valid=%v err=%v", c.observation, c.blocked, c.valid, err)
			}
			if !c.valid && !reflect.DeepEqual(receiver, baseline) {
				t.Fatal("invalid stale snapshot changed receiver")
			}
		})
	}
}
