//go:build linux

package cloudstorage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBaiduComposeSyncRequiresOriginalPinsAndStableWriteAccount(t *testing.T) {
	t.Run("original-mount", func(t *testing.T) { exerciseBaiduComposeSync(t, false) })
	t.Run("original-host-journal", func(t *testing.T) { exerciseBaiduComposeSync(t, true) })
}

func exerciseBaiduComposeSync(t *testing.T, host bool) {
	if os.Geteuid() == 0 {
		t.Skip("the relay profile requires a non-root service UID")
	}
	relay, err := os.MkdirTemp("", "bdsync-mode.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(relay)
	journal := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	identity := strings.Repeat("7", 64)
	if err := os.WriteFile(filepath.Join(journal, "baidu-journal.identity"), []byte(identity+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	fingerprint, err := BaiduUploadJournalFingerprint(journal)
	if err != nil {
		t.Fatal(err)
	}
	const callback = "http://127.0.0.1:17391/baidu/oauth"
	const folder = "/approved"
	current := true
	data := func() bool { return current }
	id, checks := 1234, 0
	rosterCalls := 0
	rosterEnabled, localCurrent, invalidateOnSecondList := false, true, false
	changeAccountOnSecondList := false
	peer := baiduDirectoryFixtureTransport(func(r *http.Request) (*http.Response, error) {
		if rosterEnabled && r.Method == http.MethodGet && r.URL.Path == "/rest/2.0/xpan/file" && r.URL.Query().Get("method") == "list" && r.URL.Query().Get("dir") == folder {
			rosterCalls++
			if rosterCalls == 2 {
				if invalidateOnSecondList {
					localCurrent = false
				}
				if changeAccountOnSecondList {
					id++
				}
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"errno":0,"list":[{"fs_id":42,"path":"/approved/existing.txt","server_filename":"existing.txt","isdir":0,"size":9}]}`))}, nil
		}
		if r.Method != http.MethodGet || r.URL.Path != "/rest/2.0/xpan/nas" || r.URL.Query().Get("method") != "uinfo" {
			t.Fatalf("account gate accessed more than identity: %s %s", r.Method, r.URL.Path)
		}
		checks++
		body := fmt.Sprintf(`{"errno":0,"uk":%d}`, id)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	makeBrowser := func(timed bool) (*BrowserConnection, error) {
		if host {
			exact, err := openBaiduUploadFence(journal, identity, fingerprint)
			if err != nil {
				return nil, err
			}
			t.Cleanup(func() { exact.(*pinnedBaiduFence).root.Close() })
			client := ownedBaiduJournalTransport(t, exact, "fixtureBaidu", folder)
			return newBaiduRelayedHostJournalBrowser("fixtureBaidu", "owned-secret", callback, folder, relay, client, data, timed, peer)
		}
		constructor := NewBaiduRelayedManualUploadBrowser
		if timed {
			constructor = NewBaiduRelayedSyncBrowser
		}
		return constructor("fixtureBaidu", "owned-secret", callback, folder, relay, journal, identity, fingerprint, data, peer)
	}
	manual, err := makeBrowser(false)
	if err != nil || !manual.baiduUploadReady() {
		t.Fatalf("manual profile not usable: %v", err)
	}
	if _, err := manual.BindBaiduScheduledUpload("owner", folder); !errors.Is(err, ErrScope) || manual.Status("owner").BaiduScheduleUpload {
		t.Fatal("manual profile exposed timed writes")
	}
	sync, err := makeBrowser(true)
	if err != nil || !sync.Status("owner").BaiduScheduleUpload || checks != 0 {
		t.Fatalf("expected opt-in capability without provider traffic: %v; calls %d", err, checks)
	}
	if got := manual.BaiduSetupStatus("owner"); got.Mode != "managed-manual-upload" || got.WriteCustody != "ready" || got.Consent != "required" || got.SettingsEditable {
		t.Fatalf("unexpected manual setup: %+v", got)
	}
	if got := sync.BaiduSetupStatus("owner"); got.Mode != "managed-sync" || got.WriteCustody != "ready" || got.Consent != "required" || got.SettingsEditable || checks != 0 {
		t.Fatalf("unexpected sync setup or provider traffic: %+v, checks=%d", got, checks)
	}
	if _, err := sync.BindBaiduScheduledUpload("owner", folder); !errors.Is(err, ErrScope) {
		t.Fatal("timed write bound without owner grant")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader, err := sync.reader("fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	sync.lease = &browserLease{owner: "owner", ctx: ctx, cancel: cancel, reader: reader, expires: time.Now().Add(time.Minute)}
	unbound, err := sync.BindBaiduScheduledUpload("owner", folder)
	if err != nil {
		t.Fatal(err)
	}
	if err := unbound.verifyWriteAccount(ctx); !errors.Is(err, ErrScope) || checks != 0 {
		t.Fatal("unbound timed write did not fail before contacting peer")
	}
	bound, err := unbound.WithWriteAccount(ctx)
	if err != nil || bound == unbound || !bound.Active() || checks != 1 {
		t.Fatalf("expected new account-bound job: %v; calls %d", err, checks)
	}
	if err := bound.verifyWriteAccount(ctx); err != nil || checks != 2 {
		t.Fatalf("original account not recognized: %v; calls %d", err, checks)
	}
	id++
	if err := bound.verifyWriteAccount(ctx); !errors.Is(err, ErrScope) || checks != 3 {
		t.Fatalf("changed account did not stop timed write: %v; calls %d", err, checks)
	}
	if _, err := bound.PresetAccount(ctx); !errors.Is(err, ErrScope) || checks != 4 {
		t.Fatal("saved-pair verifier accepted a different account than the armed write job")
	}
	current = false
	if got := sync.BaiduSetupStatus("owner"); got.Mode != "managed-sync" || got.WriteCustody != "blocked" || got.Consent != "connected" || got.SettingsEditable || checks != 4 {
		t.Fatalf("changed original data volume was not reflected locally: %+v, checks=%d", got, checks)
	}
	if got := sync.BaiduSetupStatus("non-owner"); got.Consent != "required" || checks != 4 {
		t.Fatalf("setup disclosed the original session's consent: %+v, checks=%d", got, checks)
	}
	if bound.Active() || !errors.Is(bound.verifyWriteAccount(ctx), ErrScope) || checks != 4 {
		t.Fatal("changed volume did not stop without a provider call")
	}

	current = true
	id = 1234
	rosterEnabled = true
	verifyLocal := func(context.Context) error {
		if localCurrent {
			return nil
		}
		return ErrScope
	}
	input := []BaiduCompareFile{{Name: "existing.txt", Data: []byte("local doc")}}
	active := func() bool { return true }
	if out, err := bound.UploadMissing(ctx, input, active, verifyLocal); err != nil || out.Kept != 1 || out.Added != 0 || rosterCalls != 2 {
		t.Fatalf("live existing-file round = %+v, err=%v, roster calls=%d", out, err, rosterCalls)
	}
	rosterCalls = 0
	invalidateOnSecondList = true
	if out, err := bound.UploadMissing(ctx, input, active, verifyLocal); !errors.Is(err, ErrScope) || out.Kept != 0 || out.Added != 0 || rosterCalls != 2 {
		t.Fatalf("stale local proof published a successful round: %+v, err=%v, roster calls=%d", out, err, rosterCalls)
	}

	invalidateOnSecondList = false
	changeAccountOnSecondList = true
	localCurrent = true
	rosterCalls, checks = 0, 0
	if out, err := bound.UploadMissing(ctx, input, active, verifyLocal); !errors.Is(err, ErrScope) || out.Kept != 0 || out.Added != 0 || rosterCalls != 2 || checks != 2 {
		t.Fatalf("account changed while listing but round was accepted: %+v, err=%v, roster calls=%d, identity checks=%d", out, err, rosterCalls, checks)
	}

	work := BaiduPairWork{
		Local: "owned", Binding: "exact-local-proof", Roster: []BaiduPairLocal{{Name: "existing.txt"}},
		Active: active, Check: verifyLocal,
		Read: func(context.Context, BaiduPairLocal) ([]byte, error) {
			t.Fatal("retained namesake attempted a local read")
			return nil, ErrScope
		},
		Save: func(context.Context, Download) (string, error) {
			t.Fatal("retained namesake attempted a local save")
			return "", ErrScope
		},
		ValidateImport: func(string) bool { return true },
	}
	id, rosterCalls, checks = 1234, 0, 0
	changeAccountOnSecondList = false
	if out, err := bound.RunPair(ctx, work); err != nil || out.Kept != 1 || out.Imported != 0 || out.Uploaded != 0 || rosterCalls != 2 {
		t.Fatalf("live paired namesake round = %+v, err=%v, roster calls=%d", out, err, rosterCalls)
	}
	id, rosterCalls, checks = 1234, 0, 0
	changeAccountOnSecondList = true
	if out, err := bound.RunPair(ctx, work); !errors.Is(err, ErrScope) || out.Kept != 0 || out.Imported != 0 || out.Uploaded != 0 || rosterCalls != 2 || checks != 2 {
		t.Fatalf("paired round accepted an account changed during listing: %+v, err=%v, roster calls=%d, identity checks=%d", out, err, rosterCalls, checks)
	}

	t.Run("native saved pair retains verified account per round", func(t *testing.T) {
		changeAccountOnSecondList, invalidateOnSecondList = false, false
		id, rosterCalls, checks = 1234, 0, 0
		native, err := NewBaiduDirectoryUploadBrowser("fixtureBaidu", "owned-secret", callback, folder, journal, identity, fingerprint, peer)
		if err != nil {
			t.Fatal(err)
		}
		nativeReader, err := native.reader("fixture-token")
		if err != nil {
			t.Fatal(err)
		}
		liveGrant := strings.Repeat("a", 42) + "A"
		native.lease = &browserLease{owner: "owner", ctx: ctx, cancel: cancel, reader: nativeReader, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: liveGrant}
		t.Run("manual preview and commit pin the viewed lease before consuming a review", func(t *testing.T) {
			defer func() { rosterCalls = 0 }()
			pair := func(grant, review string) (BaiduPairView, error) {
				input := work
				input.ExpectedGrant = grant
				return native.BaiduPair(ctx, "owner", folder, review, input)
			}
			live := native.lease
			oldGrant := strings.Repeat("A", 43)
			oldCtx, retire := context.WithCancel(ctx)
			defer retire()
			native.lease = &browserLease{owner: "owner", ctx: oldCtx, cancel: retire, reader: nativeReader, expires: time.Now().Add(time.Minute), baiduDirectoryGrant: oldGrant}
			oldDraft, err := pair(oldGrant, "")
			if err != nil || len(oldDraft.Review) != 43 || rosterCalls != 2 {
				t.Fatal("initial owner preview failed")
			}
			native.Disconnect("owner")
			native.lease = live
			rosterCalls = 0
			if _, err := pair(liveGrant, oldDraft.Review); !errors.Is(err, ErrScope) || rosterCalls != 0 {
				t.Fatal("old nonce survived a same-owner replacement")
			}
			draft, err := pair(liveGrant, "")
			if err != nil || len(draft.Review) != 43 || rosterCalls != 2 {
				t.Fatal("current owner could not preview the namesake")
			}
			for _, old := range []string{oldGrant, liveGrant[:42], liveGrant + " "} {
				for _, review := range []string{"", draft.Review} {
					if _, err := pair(old, review); !errors.Is(err, ErrScope) || rosterCalls != 2 {
						t.Fatal("wrong grant reached even a roster read")
					}
				}
			}
			if got, err := pair(liveGrant, draft.Review); err != nil || got.Kept != 1 || got.Imported != 0 || got.Uploaded != 0 || rosterCalls != 4 {
				t.Fatal("wrong grant burned the current owner's review or namesake")
			}
			if _, err := pair(liveGrant, draft.Review); !errors.Is(err, ErrScope) || rosterCalls != 4 {
				t.Fatal("single-use review was replayed")
			}
			legacy, err := pair("", "")
			if err != nil || len(legacy.Review) != 43 {
				t.Fatal("legacy omitted grant no longer permits an explicit preview")
			}
			if got, err := pair("", legacy.Review); err != nil || got.Kept != 1 || rosterCalls != 8 {
				t.Fatal("legacy review did not follow normal admission")
			}
		})
		source, err := native.BindBaiduScheduledUpload("owner", folder)
		if err != nil {
			t.Fatal(err)
		}
		bare, err := source.WithWriteAccount(ctx)
		if err != nil || bare != source || checks != 0 {
			t.Fatalf("unpinned native admission changed: %v, identity checks=%d", err, checks)
		}
		// This is the account value the server derives and then verifies
		// against the owner-selected saved pair, not request-supplied data.
		key, err := source.PresetAccount(ctx)
		if err != nil || key == "" || checks != 1 {
			t.Fatalf("derive exact current preset account: %v, identity checks=%d", err, checks)
		}
		pinned, err := source.WithVerifiedPairAccount(key)
		if err != nil || pinned == source || checks != 1 {
			t.Fatalf("pinning the verified account did not preserve native source admission: %v, identities=%d", err, checks)
		}
		for _, changed := range []string{"", strings.Repeat("g", 64), strings.Repeat("8", 64)} {
			if _, err := pinned.WithVerifiedPairAccount(changed); !errors.Is(err, ErrScope) {
				t.Fatal("accepted malformed or changed verified pair binding")
			}
		}
		if checks != 1 {
			t.Fatal("binding a locally verified account repeated identity requests")
		}
		id, rosterCalls, checks = 1235, 0, 0
		if got, err := pinned.RunPair(ctx, work); !errors.Is(err, ErrScope) || got.Kept != 0 || got.Imported != 0 || got.Uploaded != 0 || rosterCalls != 0 || checks != 1 {
			t.Fatalf("wrong-account native saved job reached work: %+v err=%v roster=%d identity=%d", got, err, rosterCalls, checks)
		}
		rosterCalls, checks = 0, 0
		if got, err := bare.RunPair(ctx, work); err != nil || got.Kept != 1 || got.Uploaded != 0 || got.Imported != 0 || rosterCalls != 2 || checks != 0 {
			t.Fatalf("bare native job unexpectedly required identity: %+v err=%v roster=%d identity=%d", got, err, rosterCalls, checks)
		}
		id, rosterCalls, checks = 1234, 0, 0
		if got, err := pinned.RunPair(ctx, work); err != nil || got.Kept != 1 || got.Uploaded != 0 || got.Imported != 0 || rosterCalls != 2 || checks != 2 {
			t.Fatalf("exact native saved account could not scan: %+v err=%v roster=%d identity=%d", got, err, rosterCalls, checks)
		}
	})
}
