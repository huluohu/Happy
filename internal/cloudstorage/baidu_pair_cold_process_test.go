//go:build linux || darwin

package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// This covers the local scheduler backend across separate OS processes, not
// HTTP owner enrollment/OAuth, an actual provider, or browser/Compose custody.
const baiduColdPhaseKey = "HAPPY_BAIDU_PROCESS_PAIR_TEST_PHASE"
const baiduColdBrokerKey = "HAPPY_BAIDU_PROCESS_PAIR_TEST_BROKER"

func TestBaiduPairColdProcessRejectsChangedNamesake(t *testing.T) {
	if os.Getenv(baiduColdPhaseKey) != "" {
		runBaiduColdProcessNamesake(t, os.Getenv(baiduColdBrokerKey) == "host")
		return
	}
	t.Run("pinned-local-journal", func(t *testing.T) { runBaiduColdProcessNamesake(t, false) })
	t.Run("reattached-host-journal", func(t *testing.T) { runBaiduColdProcessNamesake(t, true) })
}

func runBaiduColdProcessNamesake(t *testing.T, broker bool) {
	const phaseKey = baiduColdPhaseKey
	const rootKey = "HAPPY_BAIDU_PROCESS_PAIR_TEST_ROOT"
	const pinKey = "HAPPY_BAIDU_PROCESS_PAIR_TEST_PIN"
	const app, folder, name = "fixture-app", "/approved", "namesake.txt"
	const original, replacement, pending = "original record", "different bytes", "pending.txt"
	identity := strings.Repeat("f", 64)
	hash := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	phase, root, pin := os.Getenv(phaseKey), os.Getenv(rootKey), os.Getenv(pinKey)
	journal := filepath.Join(root, "journal")
	entry := baiduAttemptEntry(app, folder, name)
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if phase == "" {
		var err error
		root, err = filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		journal = filepath.Join(root, "journal")
		for _, base := range []string{"journal", "cloned-journal", "original-data", "cold-data"} {
			if err := os.Mkdir(filepath.Join(root, base), 0700); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(journal, baiduFenceMarker), []byte(identity+"\n"))
		write(filepath.Join(root, "original-data", name), []byte(original))
		pin, err = BaiduUploadJournalFingerprint(journal)
		if err != nil {
			t.Fatal(err)
		}
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		run := func(phase string) int {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-test.run=^TestBaiduPairColdProcessRejectsChangedNamesake$", "-test.count=1")
			cmd.Env = []string{phaseKey + "=" + phase, rootKey + "=" + root, pinKey + "=" + pin}
			if broker {
				cmd.Env = append(cmd.Env, baiduColdBrokerKey+"=host")
			}
			out, err := cmd.CombinedOutput() // The seed process exits before any cold copy.
			if err != nil {
				t.Fatalf("owned process %s: %v\n%s", phase, err, out)
			}
			return cmd.ProcessState.Pid()
		}
		first := run("seed")
		journalBefore := read(filepath.Join(journal, entry))
		markerBefore := read(filepath.Join(journal, baiduFenceMarker))
		for _, base := range []string{baiduFenceMarker, entry} {
			write(filepath.Join(root, "cloned-journal", base), read(filepath.Join(journal, base)))
		}
		source, target := filepath.Join(root, "original-data", name), filepath.Join(root, "cold-data", name)
		write(target, read(source))
		a, err := os.Stat(source)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.Stat(target)
		if err != nil || os.SameFile(a, b) || len(original) != len(replacement) || original == replacement {
			t.Fatal("not an independent same-length copy perturbation", err)
		}
		if second := run("exact"); first == second || string(read(target)) != original {
			t.Fatal("independent exact reopen changed the cold copy")
		}
		write(target, []byte(replacement))
		if second := run("reopen"); first == second {
			t.Fatal("the two owned phases did not use independent processes")
		}
		if string(read(source)) != original || string(read(target)) != replacement ||
			!bytes.Equal(read(filepath.Join(journal, entry)), journalBefore) ||
			!bytes.Equal(read(filepath.Join(journal, baiduFenceMarker)), markerBefore) ||
			!bytes.Equal(read(filepath.Join(root, "cloned-journal", entry)), journalBefore) ||
			!bytes.Equal(read(filepath.Join(root, "cloned-journal", baiduFenceMarker)), markerBefore) {
			t.Fatal("one of the process phases changed existing bytes")
		}
		for state, names := range map[string][]string{"journal": {baiduFenceMarker, entry}, "cloned-journal": {baiduFenceMarker, entry}, "cold-data": {name}} {
			entries, err := os.ReadDir(filepath.Join(root, state))
			if err != nil || len(entries) != len(names) {
				t.Fatalf("%s gained or lost entries: %v", state, err)
			}
			for _, item := range entries {
				if !slices.Contains(names, item.Name()) {
					t.Fatalf("%s gained unexpected entry %q", state, item.Name())
				}
			}
		}
		return
	}

	if root == "" || !filepath.IsAbs(root) || !ValidBaiduUploadJournalIdentity(pin) {
		t.Fatal("missing owned child fixture descriptor")
	}
	f, err := openBaiduUploadFence(journal, identity, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer f.(*pinnedBaiduFence).root.Close()
	if broker {
		ctx, cancel := context.WithCancel(t.Context())
		host, client := net.Pipe()
		done := make(chan struct{})
		go func(original baiduUploadFence) {
			defer close(done)
			serveBaiduHostJournal(ctx, host, app, folder, original, func() bool { return true })
		}(f)
		defer func() {
			cancel()
			client.Close()
			<-done
		}()
		f = newBaiduHostJournalClient(ctx, client, app, folder)
	}
	if phase == "seed" {
		raw := read(filepath.Join(root, "original-data", name))
		if string(raw) != original {
			t.Fatal("wrong seed data")
		}
		if err := f.reserveBaidu(app, folder, name, hash(raw), len(raw)); err != nil {
			t.Fatal(err)
		}
		return
	}
	if phase != "reopen" && phase != "exact" {
		t.Fatal("unknown child phase")
	}
	if clone, err := openBaiduUploadFence(filepath.Join(root, "cloned-journal"), identity, pin); !errors.Is(err, ErrBaiduUploadReserved) || clone != nil {
		t.Fatal("byte-identical clone restored original write custody", err)
	}
	if !f.priorExactBaidu(app, folder, name, hash([]byte(original)), len(original)) {
		t.Fatal("exact original durable reservation missing after new process")
	}
	var lists int
	uk := 761
	transport := deviceBaiduBatchTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Host != "baidu-owned.invalid" {
			t.Fatalf("unowned or mutating request at %q", r.URL.Path)
		}
		switch {
		case r.URL.Path == "/rest/2.0/xpan/nas" && q.Get("method") == "uinfo":
			return deviceBatchResponse(fmt.Sprintf(`{"errno":0,"uk":%d}`, uk))
		case r.URL.Path == "/rest/2.0/xpan/file" && q.Get("method") == "list" && q.Get("dir") == folder:
			lists++
			return deviceBatchResponse(`{"errno":0,"list":[{"fs_id":76,"path":"/approved/pending.txt","server_filename":"pending.txt","isdir":0,"size":7}]}`)
		default:
			t.Fatalf("unplanned request or body read at %q", r.URL.Path)
			return nil, ErrProvider
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	catalog, err := newBaiduApprovedCatalog("https://baidu-owned.invalid", folder, "owned-fixture", transport)
	if err != nil {
		t.Fatal(err)
	}
	c := &BrowserConnection{provider: "baidu", folder: folder, clock: time.Now, baiduDirectoryApp: app, baiduUpload: &baiduBrowserUpload{app: app, fence: f},
		openDirectory: func(context.Context, string) (*baiduDirectorySession, error) {
			t.Fatal("unexpected directory consent")
			return nil, ErrScope
		},
		lease: &browserLease{owner: "owned", reader: catalog, ctx: ctx, cancel: cancel, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: strings.Repeat("b", 43)}}
	source, err := c.BindBaiduScheduledUpload("owned", folder)
	if err != nil {
		t.Fatal(err)
	}
	account, err := source.PresetAccount(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source, err = source.WithVerifiedPairAccount(account)
	if err != nil {
		t.Fatal(err)
	}
	localPath := filepath.Join(root, "cold-data", name)
	local := read(localPath)
	initial, err := os.Stat(localPath)
	expected := replacement
	if phase == "exact" {
		expected = original
	}
	if err != nil || string(local) != expected {
		t.Fatal("wrong cold namesake precondition", err)
	}
	checkLocal := func(context.Context) error {
		current, err := os.Stat(localPath)
		if err != nil || !os.SameFile(initial, current) || !bytes.Equal(read(localPath), local) {
			return ErrScope
		}
		return nil
	}
	result, err := source.RunPair(ctx, BaiduPairWork{Local: "cold-data", Binding: "independent-owned-copy", Roster: []BaiduPairLocal{{Name: name, SHA256: hash(local), Bytes: len(local)}},
		Active: func() bool { return true }, Check: checkLocal, ValidateImport: func(n string) bool { return n == pending },
		Read: func(context.Context, BaiduPairLocal) ([]byte, error) {
			if phase == "exact" {
				return read(localPath), nil
			}
			t.Fatal("started reading a changed namesake for upload")
			return nil, ErrScope
		},
		Save: func(context.Context, Download) (string, error) {
			t.Fatal("started a pending import")
			return "", ErrScope
		}})
	want := []baiduPairStep{{name, "upload", "not-started"}, {pending, "import", "not-started"}}
	if phase == "exact" {
		want[0].State = "unknown"
		proof := BaiduFileDigest{Name: name, SHA256: hash(local), Size: len(local)}
		if !errors.Is(err, ErrBaiduScheduledWrite) || !result.Stopped || result.CheckUpload != proof ||
			result.Uploaded != 0 || result.Imported != 0 || !slices.Equal(result.Steps, want) {
			t.Fatalf("unsettled recovery: %+v %v", result, err)
		}
		revision := strings.Repeat("a", 48)
		pin, err := NewBaiduPairReceiptAccount(revision, account)
		if err != nil {
			t.Fatal(err)
		}
		verify, err := pin.Verifier(revision, folder, nil)
		if err != nil {
			t.Fatal(err)
		}
		compare := func() ([]string, error) {
			return c.VerifyBaiduFiles(ctx, "owned", strings.Repeat("b", 43), []BaiduFileDigest{proof}, source.Active, verify)
		}
		before := lists
		uk = 762
		if got, err := compare(); !errors.Is(err, ErrBaiduRecoveryAccount) || got != nil || lists != before {
			t.Fatalf("wrong account reached catalog: %v %v lists=%d", got, err, lists)
		}
		uk = 761
		if got, err := compare(); err != nil || !slices.Equal(got, []string{"not-visible"}) || lists <= before {
			t.Fatalf("original account read: %v %v lists=%d", got, err, lists)
		}
		return
	}
	if !errors.Is(err, ErrBaiduPairLocalRecordUnverified) || !result.Stopped || result.CheckUpload != (BaiduFileDigest{}) ||
		result.Uploaded != 0 || result.Imported != 0 || !slices.Equal(result.Steps, want) || lists == 0 {
		t.Fatalf("wrong cold stop: result=%+v lists=%d err=%v", result, lists, err)
	}
}
