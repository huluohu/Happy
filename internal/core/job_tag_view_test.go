package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/filebrowser"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// Literal fd7600d Job decoder and separate detector chain, with the reserved
// Cloudflare, MCP and Rclone envelopes added after the original fold.
// No oracle entrypoint uses the production tag view or reserved-tag detectors.

func jobFoldOldDecode(j *Job, raw []byte) error {
	if jobFoldOldDocker(raw) {
		return decodeDockerJob(raw, j)
	}
	if jobFoldOldTerminal(raw) {
		return decodeTerminalJob(raw, j)
	}
	if jobFoldOldFTP(raw) {
		return decodeFTPJob(raw, j)
	}
	if jobFoldOldDLNA(raw) {
		return decodeDLNAJob(raw, j)
	}
	type plain Job
	var probe map[string]json.RawMessage
	if e := json.Unmarshal(raw, &probe); e != nil {
		return e
	}
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	// Independent probes preserve the added envelope priority without
	// delegating tag recognition to the production decoder.
	if jobFoldCloudflareEnvelope(raw, probe) {
		if e := validateCloudflareDNSJobJSON(raw, Job(v)); e != nil {
			return e
		}
	}
	hasMCP, hasRclone := false, false
	for k, value := range probe {
		var op string
		_ = json.Unmarshal(value, &op)
		hasMCP = hasMCP || strings.EqualFold(k, "mcpGrant") ||
			(strings.EqualFold(k, "operation") || strings.EqualFold(k, "action")) && (op == mcpGrantCreateOperation || op == mcpGrantRevokeOperation)
		hasRclone = hasRclone || strings.EqualFold(k, "rclone") ||
			strings.EqualFold(k, "operation") && op == rcloneCopyOperation
	}
	if hasMCP {
		if e := validateMCPJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if jobFoldOldDevice(raw) {
		if e := validateDeviceJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if jobFoldOldCF(raw) {
		if e := validateCloudflaredJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if hasRclone {
		if e := validateRcloneJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if jobFoldOldDAV(raw) {
		if e := validateWebDAVInitializerJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if jobFoldOldFiles(raw) {
		if e := validateFileInitializationJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	// Match the decoded operation, including legacy encoding/json aliases,
	// before applying the closed WoL-only codec.
	var exactOperation string
	json.Unmarshal(probe["operation"], &exactOperation)
	isWOL := v.Operation == wolSendOperation || exactOperation == wolSendOperation
	for k := range probe {
		if strings.EqualFold(k, "wol") {
			isWOL = true
		}
	}
	if isWOL {
		keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "code", "version", "at", "wol"}
		required := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "wol"}
		if _, e := wolExactObject(raw, keys, required); e != nil {
			return fail("wol_receipt_invalid")
		}
	}
	*j = Job(v)
	if isWOL && !validWOLJob(*j) {
		return fail("wol_receipt_invalid")
	}
	return nil
}

func jobFoldCloudflareEnvelope(raw []byte, fields map[string]json.RawMessage) bool {
	if fields == nil {
		return true // A null Job is not a valid persistent receipt.
	}
	// Examine all field occurrences independently of map's last-value semantics.
	var names struct{}
	if err := json.Unmarshal(raw, &names); err != nil {
		return true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	_, _ = d.Token()
	for d.More() {
		k, _ := d.Token()
		if strings.EqualFold(k.(string), "cloudflareDNS") {
			return true
		}
		var content json.RawMessage
		_ = d.Decode(&content)
		var op string
		_ = json.Unmarshal(content, &op)
		if op == cloudflareDNSUpdateOperation && (strings.EqualFold(k.(string), "operation") || strings.EqualFold(k.(string), "action")) {
			return true
		}
	}
	return false
}

func jobFoldOldDocker(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return false
	}
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if s, ok := k.(string); ok && strings.EqualFold(s, "operation") {
			var op string
			if json.Unmarshal(value, &op) == nil && strings.HasPrefix(strings.ToLower(op), "docker.") {
				return true
			}
		}
	}
	return false
}

func jobFoldOldTerminal(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if k, ok := key.(string); ok && strings.EqualFold(k, "operation") {
			var op string
			if json.Unmarshal(value, &op) == nil && terminalOperation(op) {
				return true
			}
		}
	}
	return false
}

func jobFoldOldFTP(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if k, ok := key.(string); ok && strings.EqualFold(k, "operation") {
			var op string
			if json.Unmarshal(value, &op) == nil && ftpOperation(op) {
				return true
			}
		}
	}
	return false
}

func jobFoldOldDLNA(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		if k, ok := key.(string); ok && strings.EqualFold(k, "operation") {
			var operation string
			if json.Unmarshal(value, &operation) == nil && (operation == dlnaStartOperation || operation == dlnaStopOperation) {
				return true
			}
		}
	}
	return false
}

func jobFoldOldDevice(raw []byte) bool {
	// Reuse the existing streaming detector's key handling, not a duplicate-losing map.
	return jobFoldOldIdentityDevice(raw)
}

func jobFoldOldIdentityDevice(raw []byte) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var op string
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &op) == nil && deviceOperation(op) {
			return true
		}
	}
	return false
}

func jobFoldOldCF(raw []byte) bool {
	// Stream every key: a duplicate/alias hidden by map decoding still enters the
	// exact codec instead of falling back to a permissive legacy operation.
	return jobFoldOldOperation(raw, cloudflaredPrepareOperation) || jobFoldOldOperation(raw, cloudflaredStartOperation) || jobFoldOldOperation(raw, cloudflaredStopOperation)
}

func jobFoldOldOperation(raw []byte, operation string) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var op string
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &op) == nil && op == operation {
			return true
		}
	}
	return false
}

func jobFoldOldDAV(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return false
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var operation string
		if strings.EqualFold(key, "operation") && json.Unmarshal(value, &operation) == nil && operation == webdavInitializeOperation {
			return true
		}
	}
	return false
}

func jobFoldOldFiles(raw []byte) bool {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return false
		}
		k, ok := tok.(string)
		if !ok {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		var op string
		if strings.EqualFold(k, "operation") && json.Unmarshal(value, &op) == nil && op == fileInitializeOperation {
			return true
		}
	}
	return false
}

var jobFoldBenchmarkJSON = []byte(`{"operation":"legacy","planId":"plan","id":"fixture","actor":"fixture","digest":"digest","status":"succeeded","version":1,"at":"2026-11-17T00:00:00Z"}`)

func jobFoldSeeds() []Job {
	return []Job{{}, {ID: "sentinel", Key: "temporary-not-persisted", Status: "unknown", SessionSelection: &SessionSelection{IDs: []string{}}, At: time.Unix(1, 2).UTC()}, {ID: "populated", WOL: &WOLIntent{Ordinal: 2}, STUN: &STUNObservation{Scope: "sentinel"}, Rclone: &RcloneIntent{ResultVerified: true}, SessionSelection: &SessionSelection{IDs: []string{"original"}}}}
}
func jobFoldValidJSON(t testing.TB) []string {
	t.Helper()
	var out []string
	operations := []string{"legacy", dockerStartOperation, dockerStopOperation, terminalStartOperation, terminalStopOperation, ftpStartOperation, ftpStopOperation, dlnaStartOperation, dlnaStopOperation, deviceApproveOperation, deviceRevokeOperation, cloudflaredPrepareOperation, cloudflaredStartOperation, cloudflaredStopOperation, webdavInitializeOperation, fileInitializeOperation, rcloneCopyOperation, wolSendOperation}
	for _, op := range operations {
		j := Job{Operation: op, ID: strings.Repeat("a", 48), PlanID: strings.Repeat("b", 48), Actor: strings.Repeat("c", 64), Digest: strings.Repeat("d", 64), Service: "fixture", Status: "succeeded", Version: 1, At: time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)}
		if terminalOperation(op) {
			j.Service = strings.Repeat("e", 48)
		}
		if deviceOperation(op) {
			j.Service = "dev-" + strings.Repeat("e", 32)
		}
		if op == fileInitializeOperation {
			j.Service = ""
		}
		if op == rcloneCopyOperation {
			j.Service = ""
			j.Rclone = &RcloneIntent{ComponentJobID: strings.Repeat("a", 32), ComponentPlanID: strings.Repeat("b", 32), ComponentDigest: strings.Repeat("c", 64), DestinationID: strings.Repeat("d", 32), Source: filebrowser.Item{ID: "f-" + strings.Repeat("e", 32), Name: "owned-fixture", SHA256: strings.Repeat("f", 64), Revision: 1}, ResultVerified: true}
		}
		if op == wolSendOperation {
			c, e := normalizeWOL(*wolSpec().WOL)
			if e != nil {
				t.Fatal(e)
			}
			f, e := wolFrontier(nil, c.MAC)
			if e != nil {
				t.Fatal(e)
			}
			j.WOL = &WOLIntent{Ordinal: 1, Review: WOLReview{Target: WOLTarget{Config: c, InterfaceIndex: 7, PayloadBytes: 102, Datagrams: 1}, Frontier: f}}
			j.Digest = digest(Spec{Kind: "wol", Name: j.Service, Enabled: true, WOL: &c})
			j.Code = "wol_socket_accepted"
		}
		raw, e := json.Marshal(j)
		if e != nil {
			t.Fatalf("serialize valid %s: %v", op, e)
		}
		var old Job
		if e = jobFoldOldDecode(&old, raw); e != nil {
			t.Fatalf("old codec valid %s: %v", op, e)
		}
		out = append(out, string(raw))
	}
	return out
}
func jobFoldCorpus(t testing.TB) []string {
	t.Helper()
	corpus := []string{`null`, `[]`, `true`, `0`, `"text"`, `{}`, `{`, `{"operation":`, `{"operation":"legacy"} {}`, `{"operation":"legacy"} trailing`, `{"unknown":true}`, `{"Operation":"wol.send"}`, `{"operation":"wol.send","Operation":"legacy"}`, `{"rclone":null}`, `{"RCLONE":false}`, `{"nested":{"operation":"docker.start"}}`, "{\"operation\":\"legacy\",\"x\":\"\xff\"}", `{"operat\u0069on":"DOCKER.unknown"}`, `{"operation":"docker.\ud800"}`, `{"operation":"\u0044OCKER.start"}`}
	ops := []string{"docker.start", "DOCKER.future", "terminal.start", "terminal.end", "Terminal.start", "ftp.start", "dlna.stop", "identity.device.approve", "cloudflared.prepare", "cloudflared.start", "cloudflared.stop", "rclone.copy_private_file", "webdav.initialize", "files.initialize", "wol.send", "legacy"}
	for _, a := range ops {
		raw := fmt.Sprintf(`{"Operation":%q,"extra":{}}`, a)
		for cut := 0; cut < len(raw); cut++ {
			corpus = append(corpus, raw[:cut])
		}
		for _, key := range []string{"operation", "Operation", "OPERATION", "operat\\u0069on"} {
			for _, value := range []string{fmt.Sprintf("%q", a), `null`, `false`, `1`, `[]`, `{}`} {
				corpus = append(corpus, fmt.Sprintf(`{"%s":%s}`, key, value))
			}
		}
		for _, b := range ops {
			corpus = append(corpus, fmt.Sprintf(`{"operation":%q,"Operation":%q}`, a, b), fmt.Sprintf(`{"operation":%q,"operation":%q}`, a, b))
		}
		for _, tail := range []string{`,"broken":`, `,"broken":{`, `,1:true}`, `,"operation":false}`, `,"operation":"legacy"}`, `}`, `} []`} {
			corpus = append(corpus, fmt.Sprintf(`{"operation":%q`, a)+tail, `{"broken":`+fmt.Sprintf(`,"operation":%q}`, a))
		}
	}
	for _, a := range ops[:8] {
		for _, b := range ops[8:12] {
			corpus = append(corpus, fmt.Sprintf(`{"operation":%q,"OPERATION":%q,"Operation":"docker.unknown"}`, a, b))
		}
	}
	valid := jobFoldValidJSON(t)
	corpus = append(corpus, valid...)
	for _, raw := range valid {
		for _, extra := range []string{`,"future":true}`, `,"operation":"legacy"}`, `,"code":null}`, `,"status":false}`, `,"version":1.5}`, `,"wol":null}`, `,"rclone":null}`} {
			corpus = append(corpus, raw[:len(raw)-1]+extra)
		}
	}
	return corpus
}
func jobFoldError(e error) string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%T:%v", e, e)
}
func TestJobTagFoldCompleteDecoderDifferential(t *testing.T) {
	corpus := jobFoldCorpus(t)
	for i, raw := range corpus {
		for seed, old := range jobFoldSeeds() {
			current := jobFoldSeeds()[seed]
			eo := jobFoldOldDecode(&old, []byte(raw))
			en := current.UnmarshalJSON([]byte(raw))
			if jobFoldError(eo) != jobFoldError(en) || !reflect.DeepEqual(old, current) {
				t.Fatalf("case%d seed%d raw=%q old=%s new=%s\nold=%#v\nnew=%#v", i, seed, raw, jobFoldError(eo), jobFoldError(en), old, current)
			}
		}
	}
	t.Logf("%d raw cases x3 complete receivers = %d direct-method comparisons", len(corpus), len(corpus)*3)
}
func TestJobTagFoldConcurrentIsolation(t *testing.T) {
	corpus := jobFoldCorpus(t)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < 16; n++ {
				raw := []byte(corpus[(worker*31+n*17)%len(corpus)])
				old := jobFoldSeeds()[2]
				current := jobFoldSeeds()[2]
				eo := jobFoldOldDecode(&old, raw)
				en := current.UnmarshalJSON(raw)
				if jobFoldError(eo) != jobFoldError(en) || !reflect.DeepEqual(old, current) {
					t.Errorf("concurrent %d/%d changed", worker, n)
				}
			}
		}(worker)
	}
	wg.Wait()
}
func TestJobTagFoldAllocationBudget(t *testing.T) {
	var e error
	allocations := testing.AllocsPerRun(16, func() { var j Job; e = json.Unmarshal(jobFoldBenchmarkJSON, &j) })
	if e != nil {
		t.Fatal(e)
	}
	// Pinned Go1.27.4; generous room above one shared tag scan plus unchanged codecs.
	if allocations > 300 {
		t.Fatalf("repeated complete Job tag scans: %.0f allocations; budget300", allocations)
	}
	t.Logf("Job decode allocations %.0f", allocations)
}

type jobFoldOldWire Job

func (j *jobFoldOldWire) UnmarshalJSON(raw []byte) error { return jobFoldOldDecode((*Job)(j), raw) }
func BenchmarkJobTagFold(b *testing.B) {
	for _, old := range []bool{true, false} {
		name := "candidate"
		if old {
			name = "literal_baseline"
		}
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				var e error
				if old {
					var j jobFoldOldWire
					e = json.Unmarshal(jobFoldBenchmarkJSON, &j)
				} else {
					var j Job
					e = json.Unmarshal(jobFoldBenchmarkJSON, &j)
				}
				if e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}

func jobFoldExpectedVector(raw []byte) [jobTagCount]bool {
	return [jobTagCount]bool{jobFoldOldDocker(raw), jobFoldOldTerminal(raw), jobFoldOldFTP(raw), jobFoldOldDLNA(raw), jobFoldOldDevice(raw), jobFoldOldOperation(raw, cloudflaredPrepareOperation), jobFoldOldOperation(raw, cloudflaredStartOperation), jobFoldOldOperation(raw, cloudflaredStopOperation), jobFoldOldDAV(raw), jobFoldOldFiles(raw)}
}
func TestJobTagFoldEveryPredicateVector(t *testing.T) {
	corpus := jobFoldCorpus(t)
	for i, raw := range corpus {
		v := readJobTagView([]byte(raw))
		expected := jobFoldExpectedVector([]byte(raw))
		for tag, want := range expected {
			if v.has(jobTag(tag)) != want {
				t.Fatalf("case%d tag%d raw=%q want=%t view=%+v", i, tag, raw, want, v)
			}
		}
		if v.stopOffset < 0 || v.stopOffset > int64(len(raw)) {
			t.Fatalf("case%d invalid stop offset %+v", i, v)
		}
		for tag, offset := range v.first {
			if offset < 0 || offset > v.stopOffset {
				t.Fatalf("case%d tag%d match beyond stopped prefix %+v", i, tag, v)
			}
		}
	}
	t.Logf("%d raw cases x10 independent streaming predicates", len(corpus))
}
func TestJobTagFoldPrefixOffsetsAndPriority(t *testing.T) {
	first := `{"Operation":"terminal.start"`
	second := first + `,"operation":"DOCKER.unknown"`
	for _, tail := range []string{``, `,"bad":{`, `}`, `} trailing`} {
		v := readJobTagView([]byte(second + tail))
		if v.first[jobTagTerminal] != int64(len(first)) || v.first[jobTagDocker] != int64(len(second)) {
			t.Fatalf("lost first completed occurrence: %+v", v)
		}
		old := jobFoldSeeds()[1]
		current := jobFoldSeeds()[1]
		eo := jobFoldOldDecode(&old, []byte(second+tail))
		en := current.UnmarshalJSON([]byte(second + tail))
		if jobFoldError(eo) != jobFoldError(en) || !strings.Contains(jobFoldError(en), "docker_receipt_invalid") || !reflect.DeepEqual(old, current) {
			t.Fatalf("earlier terminal overrode Docker priority: %v %v", eo, en)
		}
	}
	blocked := readJobTagView([]byte(`{"bad":{,"operation":"docker.start"}`))
	if blocked.has(jobTagDocker) || blocked.stop != jobTagValueError {
		t.Fatal("tag after malformed earlier value observed", blocked)
	}
	v := readJobTagView([]byte(second + `,"bad":{`))
	if v.stop != jobTagValueError {
		t.Fatal("lost value-error stopping phase", v)
	}
}
func TestJobTagFoldOuterJSONDifferential(t *testing.T) {
	for i, raw := range jobFoldCorpus(t) {
		old := jobFoldOldWire(jobFoldSeeds()[2])
		current := jobFoldSeeds()[2]
		eo := json.Unmarshal([]byte(raw), &old)
		en := json.Unmarshal([]byte(raw), &current)
		if jobFoldError(eo) != jobFoldError(en) || !reflect.DeepEqual(Job(old), current) {
			t.Fatalf("outer JSON case%d input%q old=%v new=%v", i, raw, eo, en)
		}
	}
}
