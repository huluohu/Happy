package core

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestIndependentCloudflareEvidenceKeyBounds(t *testing.T) {
	for _, key := range []string{"x", strings.Repeat("k", 129)} {
		t.Run(string(rune(len(key))), func(t *testing.T) {
			s := cloudflareEvidenceFixture()
			s.Keys = map[string]string{"owner:" + key: s.Jobs[0].ID}
			if validateCloudflareDNSEvidenceState(s) == nil {
				t.Fatalf("typed evidence accepted key length %d outside execution's 3..128 contract", len(key))
			}
		})
	}
}
func TestIndependentCloudflareEvidenceNonUTCRecovery(t *testing.T) {
	if os.Getenv("HAPPY_CF_NONUTC_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIndependentCloudflareEvidenceNonUTCRecovery$", "-test.timeout=12s")
		env := []string{}
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "TZ=") && !strings.HasPrefix(v, "HAPPY_CF_NONUTC_CHILD=") {
				env = append(env, v)
			}
		}
		cmd.Env = append(env, "TZ=Etc/GMT-8", "HAPPY_CF_NONUTC_CHILD=1")
		output, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("nonUTC child: %v\n%s", e, output)
		}
		return
	}
	_, offset := time.Now().Zone()
	if offset != 8*60*60 {
		t.Fatalf("nonUTC control failed: %d", offset)
	}
	g, _, probe := cloudflareOperationFixture(t)
	g.mu.Lock()
	g.now = func() time.Time { return time.Now().In(time.FixedZone("independent-offset", 8*60*60)) }
	s := clone(g.state)
	path := g.path
	at := g.now().Add(-time.Second).UTC()
	g.mu.Unlock()
	evidence := cloudflareEvidenceFixture()
	j := evidence.Jobs[0]
	j.Version = s.Version
	j.At = at
	j.Digest = cloudflareDNSIntentDigest(j.Service, j.Version, j.CloudflareDNS)
	a := evidence.Audit[0]
	a.At = at
	a.Digest = j.Digest
	s.Jobs = append(s.Jobs, j)
	s.Audit = append(s.Audit, a)
	s.Keys[j.Actor+":independent-key"] = j.ID
	if e := validateStateFeatureSchema(s); e != nil {
		t.Fatal(e)
	}
	g.Close()
	if e := (fileStateWriter{path}).Save(s); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if _, offset := reopened.now().Zone(); offset == 0 {
		t.Fatal("recovery did not actually run with nonUTC clock")
	}
	raw, e := json.Marshal(reopened.state)
	if e != nil {
		t.Fatal(e)
	}
	var disk diskState
	if e = json.Unmarshal(raw, &disk); e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, a := range disk.Audit {
		if a.JobID == j.ID && a.Action == "recovery" {
			count++
			if a.At.Location() != time.UTC || a.At.Before(j.At) || a.CloudflareDNS == nil {
				t.Fatal("nonUTC recovery violated typed audit contract")
			}
		}
	}
	if count != 1 {
		t.Fatal("missing/duplicate recovery audit")
	}
	if e := (fileStateWriter{path}).Save(disk); e != nil {
		t.Fatal(e)
	}
	if _, e := load(path); e != nil {
		t.Fatal(e)
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("recovery performed provider IO")
	}
}
func TestIndependentCloudflareEvidenceTerminalOrderAndCopy(t *testing.T) {
	for _, kind := range []string{"terminal-before", "recovery-succeeded", "missing-running", "copy"} {
		t.Run(kind, func(t *testing.T) {
			s := cloudflareEvidenceFixture()
			j := &s.Jobs[0]
			j.Status = "unknown"
			j.Code = "interrupted"
			a := s.Audit[0]
			a.Status = "unknown"
			a.Action = "recovery"
			a.At = a.At.Add(time.Second)
			s.Audit = append(s.Audit, a)
			switch kind {
			case "terminal-before":
				s.Audit[1].At = j.At.Add(-time.Second)
			case "recovery-succeeded":
				s.Audit[1].Status = "succeeded"
			case "missing-running":
				s.Audit = s.Audit[1:]
			case "copy":
				copied := cloneJob(*j)
				copied.CloudflareDNS.After = "192.0.2.99"
				if j.CloudflareDNS.After == copied.CloudflareDNS.After {
					t.Fatal("cloneJob aliased intent")
				}
				if e := validateCloudflareDNSEvidenceState(s); e != nil {
					t.Fatal(e)
				}
				return
			}
			if validateCloudflareDNSEvidenceState(s) == nil {
				t.Fatal("invalid terminal lifecycle accepted")
			}
		})
	}
}
