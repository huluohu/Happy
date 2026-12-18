package native

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var stockCandidateArchive = flag.String("stock-candidate-archive", "", "optional known private real candidate archive")
var stockCandidateArchivePin = flag.String("stock-candidate-archive-pin", "", "independent pin for optional known private candidate archive")

type candidateAdmissionHost struct {
	ControllerHost
	observations int
}

func (h *candidateAdmissionHost) Observe(ctx context.Context) (HostSnapshot, error) {
	h.observations++
	return h.ControllerHost.Observe(ctx)
}

func verifyTaggedPair(t *testing.T, tags string, helperOnly bool) *VerifiedBundle {
	t.Helper()
	tagged := filepath.Join(t.TempDir(), "real-tagged-go-elf")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-tags="+tags, "-o", tagged, "testdata/main.go")
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOAMD64=v1", "GOPROXY=off")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build owned non-executed ELF: %v\n%s", e, out)
	}
	raw, e := os.ReadFile(tagged)
	if e != nil {
		t.Fatal(e)
	}
	in := fixtureInventory(t, "amd64")
	chosen := &in.Product
	if helperOnly {
		chosen = &in.Helper
	}
	chosen.Path, chosen.SHA256 = tagged, hashBytes(raw)
	var buf bytes.Buffer
	if _, e = BuildBundle(in, "candidate-fixture", 1, &buf); e != nil {
		t.Fatal(e)
	}
	b, e := verifyBytes(t, buf.Bytes(), hashBytes(buf.Bytes()))
	if e != nil {
		t.Fatalf("pure archive bytes should verify: %v", e)
	}
	return b
}

func TestStockNativeLifecycleRefusesContentOnlyCandidate(t *testing.T) {
	for _, tc := range []struct {
		name, tags string
		helperOnly bool
	}{
		{"product with tagged build", "happy_native_mcp_off_candidate", false},
		{"helper with a list of tags", "other,happy_native_mcp_off_candidate", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertContentOnlyLifecycleRefusal(t, verifyTaggedPair(t, tc.tags, tc.helperOnly))
		})
	}
	t.Run("ordinary similar tag is not the reserved tag", func(t *testing.T) {
		host, _, _ := installHost(t)
		b := verifyTaggedPair(t, "happy_native_mcp_off_candidate_suffix", false)
		out, e := Preflight(t.Context(), host, "install", InstallRequest{Bundle: b, ServiceUser: "happy"})
		if e != nil || out.Status != "preflight_passed" {
			t.Fatal(out, e)
		}
	})
}

func TestStockNativeLifecycleRefusesPreviouslyBuiltCandidate(t *testing.T) {
	if *stockCandidateArchive == "" && *stockCandidateArchivePin == "" {
		t.Skip("supply the independently pinned previously built private artifact")
	}
	f, e := os.Open(*stockCandidateArchive)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	b, e := VerifyBundle(f, *stockCandidateArchivePin)
	if e != nil || b.Manifest.AdapterABI != 1 {
		t.Fatal("expected bytes of genuine ABI1-shaped content-only archive", e)
	}
	assertContentOnlyLifecycleRefusal(t, b)
}

func assertContentOnlyLifecycleRefusal(t *testing.T, b *VerifiedBundle) {
	t.Helper()
	ctx := t.Context()
	fresh, _, normal := installHost(t)
	if out, e := Preflight(ctx, fresh, "install", InstallRequest{Bundle: normal, ServiceUser: "happy"}); e != nil || out.Status != "preflight_passed" {
		t.Fatal("ordinary ABI1 positive control", out, e)
	}
	installed, _ := transitionFixture(t)
	installed.actions = nil
	paths := ProductionPaths()
	before, e := readBounded(installed.fs, paths.Activation, 16<<10)
	if e != nil {
		t.Fatal(e)
	}
	tx := filepath.Join(paths.Control, "transaction.json")
	if _, e = readBounded(installed.fs, tx, transactionLimit); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("prerequisite: prior installation has no pending transaction", e)
	}
	f, h := &candidateAdmissionHost{ControllerHost: fresh}, &candidateAdmissionHost{ControllerHost: installed}
	req := InstallRequest{Bundle: b, ServiceUser: "happy"}
	for _, tc := range []struct {
		name string
		run  func() (Outcome, error)
	}{
		{"install preflight", func() (Outcome, error) { return Preflight(ctx, f, "install", req) }},
		{"install", func() (Outcome, error) { return Install(ctx, h, req) }},
		{"upgrade preflight", func() (Outcome, error) { return Preflight(ctx, h, "upgrade", req) }},
		{"upgrade", func() (Outcome, error) { return Upgrade(ctx, h, b) }},
		{"retained preflight", func() (Outcome, error) {
			x := req
			x.ReuseRetainedID = strings.Repeat("b", 32)
			return Preflight(ctx, h, "install", x)
		}},
		{"retained install", func() (Outcome, error) {
			x := req
			x.ReuseRetainedID = strings.Repeat("b", 32)
			return Install(ctx, h, x)
		}},
		{"finish-install settlement", func() (Outcome, error) {
			return Settle(ctx, h, SettleRequest{TransactionID: strings.Repeat("b", 32), Action: FinishInstall, Bundle: b})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldTouches := f.observations + h.observations
			out, e := tc.run()
			if e == nil || out.Status != "refused" || out.Code != "native_mcp_off_content_only_candidate" || out.TransactionID != "" || len(out.AllowedActions) != 0 {
				t.Fatalf("content evidence entered lifecycle admission: status=%s code=%s error=%v", out.Status, out.Code, e)
			}
			if f.observations+h.observations != oldTouches || len(fresh.actions) != 0 || len(installed.actions) != 0 {
				t.Fatal("refusal interacted with host or manager")
			}
		})
	}
	after, e := readBounded(installed.fs, paths.Activation, 16<<10)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("refusal touched existing unit activation", e)
	}
	if _, e = readBounded(installed.fs, tx, transactionLimit); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("refusal created pending transaction", e)
	}
}
