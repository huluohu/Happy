package core

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// Independent deterministic adversarial corpus: compare unchanged production
// streaming predicates, not the candidate's own copied predicate oracle.
func TestIndependentJobFoldMutationDifferential(t *testing.T) {
	r := rand.New(rand.NewSource(20261117))
	ops := []string{"docker.start", "DoCkEr.future", "terminal.start", "terminal.end", "ftp.stop", "dlna.start", "identity.device.approve", "cloudflared.prepare", "cloudflared.start", "cloudflared.stop", "webdav.initialize", "files.initialize", "rclone.copy_private_file", "wol.send", "legacy", "Docker", "DOCKER.", "TERMINAL.start"}
	keys := []string{`"operation"`, `"Operation"`, `"OPERATION"`, `"operat\u0069on"`, `"operatıon"`, `"operation\u0000"`}
	values := []string{`null`, `false`, `[]`, `{}`, `17`, `"\ud800"`}
	for i := 0; i < 1800; i++ {
		var b strings.Builder
		b.WriteString("{")
		for n := 0; n < 1+r.Intn(8); n++ {
			if n > 0 {
				b.WriteString(",")
			}
			key := keys[r.Intn(len(keys))]
			value := fmt.Sprintf("%q", ops[r.Intn(len(ops))])
			if r.Intn(4) == 0 {
				value = values[r.Intn(len(values))]
			}
			fmt.Fprintf(&b, "%s:%s", key, value)
			if r.Intn(5) == 0 {
				b.WriteString(`,"nested":{"operation":"docker.start","data":[{},null,"cloudflared.stop"]}`)
			}
		}
		b.WriteString("}")
		raw := []byte(b.String())
		switch i % 5 {
		case 0:
			raw = raw[:r.Intn(len(raw)+1)]
		case 1:
			raw = append(raw, []byte(" trailing")...)
		case 2:
			raw = append(raw[:len(raw)-1], []byte(`,"broken":[}`)...)
		}
		expected := [jobTagCount]bool{taggedDockerJob(raw), taggedTerminalJob(raw), taggedFTPJob(raw), taggedDLNAJob(raw), taggedDeviceJob(raw), taggedOperationJSON(raw, cloudflaredPrepareOperation), taggedOperationJSON(raw, cloudflaredStartOperation), taggedOperationJSON(raw, cloudflaredStopOperation), taggedWebDAVInitializationJob(raw), taggedFileInitializationJob(raw)}
		view := readJobTagView(raw)
		for tag, want := range expected {
			if view.has(jobTag(tag)) != want {
				t.Fatalf("%d tag%d %q", i, tag, raw)
			}
		}
		for seed := range jobFoldSeeds() {
			before, after := jobFoldSeeds()[seed], jobFoldSeeds()[seed]
			oldErr, newErr := jobFoldOldDecode(&before, raw), after.UnmarshalJSON(raw)
			if jobFoldError(oldErr) != jobFoldError(newErr) || !reflect.DeepEqual(before, after) {
				t.Fatalf("%d seed%d %q old=%v new=%v", i, seed, raw, oldErr, newErr)
			}
		}
		before := jobFoldOldWire(jobFoldSeeds()[2])
		after := jobFoldSeeds()[2]
		oldErr, newErr := json.Unmarshal(raw, &before), json.Unmarshal(raw, &after)
		if jobFoldError(oldErr) != jobFoldError(newErr) || !reflect.DeepEqual(Job(before), after) {
			t.Fatalf("outer %d %q old=%v new=%v", i, raw, oldErr, newErr)
		}
	}
	t.Log("1800 independent inputs; 18000 unchanged-production predicate comparisons; 5400 direct receiver/error and 1800 outer JSON comparisons")
}
