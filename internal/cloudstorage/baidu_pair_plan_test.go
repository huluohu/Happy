package cloudstorage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestBaiduPairPlanPreservesNamesAndLocalTrash(t *testing.T) {
	sum := strings.Repeat("a", 64)
	local := []baiduPairLocal{
		{"kept.txt", sum, 1, false}, {"local-only.txt", sum, 1, false},
		{"trash.txt", "", 0, true}, {"local-parent", "", 0, true},
		{"Å.txt", sum, 1, false}, {"dup-local.txt", sum, 1, false}, {"DUP-LOCAL.txt", sum, 1, false},
	}
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{
		{Name: "KEPT.txt", Kind: KindBinary, Bytes: 2}, {Name: "remote-only.txt", Kind: KindBinary, Bytes: 3},
		{Name: "TRASH.txt", Kind: KindBinary, Bytes: 4}, {Name: "local-parent", Kind: KindBinary, Bytes: 5},
		{Name: "A\u030a.txt", Kind: KindBinary, Bytes: 6},
		{Name: "rdup.txt", Kind: KindBinary, Bytes: 7}, {Name: "RDUP.txt", Kind: KindBinary, Bytes: 7},
		{Name: "directory", Kind: KindFolder},
	}}
	x, err := planBaiduPair(local, remote)
	if err != nil || len(x.upload) != 1 || x.upload[0].name != "local-only.txt" ||
		len(x.imports) != 1 || x.imports[0].Name != "remote-only.txt" || x.kept != 4 {
		t.Fatalf("incorrect directional/protected plan: %+v %v", x, err)
	}
	remote.Coverage = ""
	if p, err := planBaiduPair(local, remote); err != ErrIncomplete || len(p.upload)+len(p.imports) != 0 {
		t.Fatal("incomplete remote roster yielded work")
	}
	remote = Catalog{Coverage: AuthorizedSubset}
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		local = append(local, baiduPairLocal{name, sum, 1, false})
	}
	if p, err := planBaiduPair(local, remote); !errors.Is(err, ErrBaiduPairRoundLimit) || !errors.Is(err, ErrInvalid) || len(p.upload)+len(p.imports) != 0 {
		t.Fatal("oversized plan should not partially select work")
	}
}

func TestBaiduPairRoundLimitRejectsBothDirectionsAtomically(t *testing.T) {
	local := []baiduPairLocal{{"local.txt", strings.Repeat("a", 64), 1, false}}
	remote := Catalog{Coverage: AuthorizedSubset}
	for _, name := range []string{"one.txt", "two.txt", "three.txt"} {
		remote.Entries = append(remote.Entries, Entry{Name: name, Kind: KindBinary, Bytes: 16 << 20})
	}
	plan, err := planBaiduPair(local, remote)
	if !errors.Is(err, ErrBaiduPairRoundLimit) || len(plan.upload) != 0 || len(plan.imports) != 0 {
		t.Fatalf("over-limit download selected work: %+v %v", plan, err)
	}
	remote.Entries = remote.Entries[:2]
	plan, err = planBaiduPair(local, remote)
	if err != nil || len(plan.upload) != 1 || len(plan.imports) != 2 {
		t.Fatalf("exact import limit did not admit both directions: %+v %v", plan, err)
	}
}

// A one-way upload task drops remote-only rows before planning: nothing is
// imported, the kept count is unchanged and remote bulk cannot stop the round.
func TestUploadOnlyCatalogPlansNoImport(t *testing.T) {
	sum := strings.Repeat("a", 64)
	local := []baiduPairLocal{{"kept.txt", sum, 1, false}, {"local-only.txt", sum, 1, false}, {"TRASH.txt", "", 0, true}}
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{
		{Name: "KEPT.txt", Kind: KindBinary, Bytes: 2}, {Name: "remote-only.txt", Kind: KindBinary, Bytes: 3},
		{Name: "big.txt", Kind: KindBinary, Bytes: 17 << 20}, {Name: "TRASH.txt", Kind: KindBinary, Bytes: 4},
		{Name: "A\u030a.txt", Kind: KindBinary, Bytes: 6},
	}}
	if p, err := planBaiduPair(local, remote); !errors.Is(err, ErrBaiduPairRoundLimit) || len(p.upload)+len(p.imports) != 0 {
		t.Fatal("the two-way plan did not stop on the oversized import", err)
	}
	before := len(remote.Entries)
	plan, err := planBaiduPair(local, uploadOnlyCatalog(remote, local))
	if err != nil || len(plan.imports) != 0 || len(plan.upload) != 1 || plan.upload[0].name != "local-only.txt" || plan.kept != 2 {
		t.Fatalf("one-way plan selected an import or lost an upload: %+v %v", plan, err)
	}
	if len(remote.Entries) != before || remote.Coverage != AuthorizedSubset {
		t.Fatal("the caller's roster was changed")
	}
}

func TestBaiduPairReceiptPreservesVerifiedUploadAcrossPartialRun(t *testing.T) {
	ctx := context.Background()
	local := []baiduPairLocal{{"only-local.txt", strings.Repeat("a", 64), 1, false}}
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{{Name: "only-remote.txt", Kind: KindBinary, Bytes: 1}}}
	p, err := planBaiduPair(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	countUpload, countImport, tryImport := 0, 0, 0
	auth := func(context.Context) error { return nil }
	upload := func(_ context.Context, f baiduPairLocal) (string, error) {
		countUpload++
		remote.Entries = append(remote.Entries, Entry{Name: f.name, Kind: KindBinary, Bytes: 1})
		return "verified", nil
	}
	save := func(_ context.Context, f Entry) (string, error) {
		tryImport++
		if tryImport == 1 {
			return "not-started", ErrBaiduGrant
		}
		countImport++
		local = append(local, baiduPairLocal{f.Name, strings.Repeat("b", 64), 1, false})
		return "verified", nil
	}
	receipt, err := runBaiduPair(ctx, p, auth, upload, save)
	if err != ErrBaiduGrant || receipt.Uploaded != 1 || receipt.Imported != 0 || !slices.Equal(receipt.Steps, []baiduPairStep{{"only-local.txt", "upload", "verified"}, {"only-remote.txt", "import", "not-started"}}) {
		t.Fatalf("partial outcome lost: %+v %v", receipt, err)
	}
	p, err = planBaiduPair(local, remote) // Fresh explicit attempt and fresh rosters.
	if err != nil {
		t.Fatal(err)
	}
	receipt, err = runBaiduPair(ctx, p, auth, upload, save)
	if err != nil || receipt.Kept != 1 || receipt.Uploaded != 0 || receipt.Imported != 1 || countUpload != 1 || countImport != 1 {
		t.Fatalf("known upload was repeated or import lost: %+v %v", receipt, err)
	}
}

func TestBaiduPairUnknownOutboundStopsInboundAndKeepsVisibleCopy(t *testing.T) {
	ctx := context.Background()
	local := []baiduPairLocal{{"only-local.txt", strings.Repeat("a", 64), 1, false}}
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{{Name: "only-remote.txt", Kind: KindBinary, Bytes: 1}}}
	p, err := planBaiduPair(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runBaiduPair(ctx, p, func(context.Context) error { return nil },
		func(context.Context, baiduPairLocal) (string, error) { return "unknown", ErrBaiduUploadUncertain },
		func(context.Context, Entry) (string, error) {
			t.Fatal("starting next direction after unknown write")
			return "", nil
		})
	if err != ErrBaiduUploadUncertain || out.Uploaded != 0 || out.Imported != 0 ||
		!slices.Equal(out.Steps, []baiduPairStep{{"only-local.txt", "upload", "unknown"}, {"only-remote.txt", "import", "not-started"}}) {
		t.Fatalf("discarded uncertainty: %+v %v", out, err)
	}
	// Without a retained local trash marker, the surviving copy can return.
	p, err = planBaiduPair(nil, remote)
	if err != nil || len(p.imports) != 1 {
		t.Fatal("missing name was not classified as fill")
	}
	p, err = planBaiduPair([]baiduPairLocal{{"only-remote.txt", "", 0, true}}, remote)
	if err != nil || len(p.imports) != 0 || p.kept != 1 {
		t.Fatal("known local removal was not protected")
	}
}

func TestBaiduPairRoundLimitDistinguishesOversizeFromInvalid(t *testing.T) {
	sum := strings.Repeat("a", 64)
	remote := Catalog{Coverage: AuthorizedSubset, Entries: []Entry{{Name: "incoming.txt", Kind: KindBinary, Bytes: 1}}}
	for _, tc := range []struct {
		name   string
		size   int
		digest string
		want   error
	}{
		{"exact limit", BaiduUploadLimit, sum, nil},
		{"one byte over", BaiduUploadLimit + 1, sum, ErrBaiduPairRoundLimit},
		{"invalid digest is never a limit hint", BaiduUploadLimit + 1, "unknown", ErrInvalid},
		{"empty file", 0, sum, ErrInvalid},
		{"negative size", -1, sum, ErrInvalid},
		{"noncanonical digest", BaiduUploadLimit + 1, strings.ToUpper(sum), ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validBaiduUpload("outgoing.txt", tc.digest, tc.size) != (tc.want == nil) {
				t.Fatal("manual upload eligibility changed")
			}
			input := []baiduPairLocal{{"outgoing.txt", tc.digest, tc.size, false}}
			plan, err := planBaiduPair(input, remote)
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err == nil && (len(plan.upload) != 1 || len(plan.imports) != 1) {
				t.Fatal("exact limit lost eligible transfers")
			}
			if err != nil && (len(plan.upload) != 0 || len(plan.imports) != 0) {
				t.Fatal("rejected plan retained partial work")
			}
		})
	}
}
