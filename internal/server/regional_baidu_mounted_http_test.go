//go:build linux || darwin

package server

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

const baiduOwnedPairOutName = "local-出站.txt"
const baiduOwnedPairOut = "local retained exact bytes 本地\n"
const baiduOwnedLaterOutName = "later-结果不明.txt"
const baiduOwnedLaterOut = "owned later exact bytes 结果\n"

type baiduOwnedPairProvider struct {
	beforeBody                                                        func() error
	firstList                                                         *baiduCreateBarrier
	coldComparison                                                    bool
	compareOnly                                                       bool
	expireCompare                                                     atomic.Bool
	listFailure                                                       atomic.Int32
	outbound                                                          string
	flipAfterAdmission                                                atomic.Bool
	createBarrier                                                     *baiduCreateBarrier
	unsavedPair                                                       bool
	standaloneTimedOriginal                                           bool
	changeUK                                                          atomic.Bool
	loseCreateReply                                                   bool
	withListedDigest                                                  bool
	pcsWithoutErrno                                                   bool
	listedDigestOverride                                              string // held under mu
	outboundNamesake                                                  string // held under mu; after restart only
	outboundReads                                                     atomic.Int32
	folder, inboundName, inbound                                      string
	mu                                                                sync.Mutex
	precreated, sent, stored                                          bool
	laterPrecreated, laterSent, laterStored                           bool
	uinfo, roster, inboundBodies, precreate, part, create, staleToken atomic.Int32
	operations                                                        atomic.Int32
}

func newBaiduOwnedPairProvider(folder, name, body string) *baiduOwnedPairProvider {
	return &baiduOwnedPairProvider{folder: folder, inboundName: name, inbound: body}
}

func (p *baiduOwnedPairProvider) handle(r *http.Request, gen int32) (*http.Response, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q, endpoint := r.URL.Query(), r.URL.Host+r.URL.Path
	if r.Header.Get("Authorization") != "" {
		return nil, false
	}
	outPath := p.folder + "/" + baiduOwnedPairOutName
	laterPath := p.folder + "/" + baiduOwnedLaterOutName
	inPath := p.folder + "/" + p.inboundName
	outBytes := baiduOwnedPairOut
	if p.outboundNamesake != "" {
		outBytes = p.outboundNamesake
	}
	// Paired tests write after the wrong-account detour on generation 3.
	// The standalone restart test writes under the original gen-1 account;
	// on generation 2 every fixture still has the distinct wrong account.
	writeGeneration := gen == 3 || p.standaloneTimedOriginal && gen == 1
	response := ""
	switch endpoint {
	case "pan.baidu.com/rest/2.0/xpan/nas":
		if r.Method != "GET" || q.Get("method") != "uinfo" {
			return nil, false
		}
		p.uinfo.Add(1)
		if gen == 2 || p.changeUK.Load() {
			response = `{"errno":0,"uk":72}`
		} else {
			response = `{"errno":0,"uk":71}`
		}
		if p.flipAfterAdmission.Swap(false) {
			p.changeUK.Store(!p.changeUK.Load())
		}
	case "pan.baidu.com/rest/2.0/xpan/file":
		if r.Method == "GET" && q.Get("method") == "list" && q.Get("dir") == p.folder {
			if p.roster.Add(1) == 1 && p.firstList != nil {
				close(p.firstList.stored)
				select {
				case <-p.firstList.release:
				case <-r.Context().Done():
					return nil, false
				case <-time.After(5 * time.Second):
					return nil, false
				}
			}
			if code := p.listFailure.Swap(0); code != 0 {
				response = fmt.Sprintf(`{"errno":%d}`, code)
				break
			}
			if p.expireCompare.Swap(false) {
				response = `{"errno":-6}`
				break
			}
			digestField := ""
			if p.withListedDigest {
				digest := fmt.Sprintf("%x", md5.Sum([]byte(p.inbound)))
				if p.listedDigestOverride != "" {
					digest = p.listedDigestOverride
				}
				digestField = fmt.Sprintf(`,"md5":%q`, digest)
			}
			response = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":42,"path":%q,"server_filename":%q,"isdir":0,"size":%d%s}`, inPath, p.inboundName, len(p.inbound), digestField)
			if p.stored {
				response += fmt.Sprintf(`,{"fs_id":75,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, outPath, baiduOwnedPairOutName, len(baiduOwnedPairOut))
			}
			if p.laterStored {
				response += fmt.Sprintf(`,{"fs_id":76,"path":%q,"server_filename":%q,"isdir":0,"size":%d}`, laterPath, baiduOwnedLaterOutName, len(baiduOwnedLaterOut))
			}
			response += "]}"
			break
		}
		if !writeGeneration || r.Method != "POST" || r.ParseForm() != nil {
			return nil, false
		}
		path, body, uploadID, fileID := outPath, baiduOwnedPairOut, "mounted-owned", 75
		precreated, sent, stored := &p.precreated, &p.sent, &p.stored
		if p.outbound == "later-lost" && r.PostForm.Get("path") == laterPath {
			path, body, uploadID, fileID = laterPath, baiduOwnedLaterOut, "later-owned", 76
			precreated, sent, stored = &p.laterPrecreated, &p.laterSent, &p.laterStored
		}
		if r.PostForm.Get("path") != path || r.PostForm.Get("rtype") != "0" ||
			r.PostForm.Get("size") != strconv.Itoa(len(body)) ||
			r.PostForm.Get("block_list") != fmt.Sprintf(`["%x"]`, md5.Sum([]byte(body))) {
			return nil, false
		}
		switch q.Get("method") {
		case "precreate":
			p.precreate.Add(1)
			if *precreated || *stored {
				return nil, false
			}
			*precreated = true
			response = fmt.Sprintf(`{"errno":0,"return_type":1,"uploadid":%q,"block_list":[0]}`, uploadID)
		case "create":
			p.create.Add(1)
			if !*precreated || !*sent || *stored || r.PostForm.Get("uploadid") != uploadID {
				return nil, false
			}
			*stored = true
			response = fmt.Sprintf(`{"errno":0,"fs_id":%d,"path":%q,"size":%d,"isdir":0}`, fileID, path, len(body))
		default:
			return nil, false
		}
	case "pan.baidu.com/rest/2.0/xpan/multimedia":
		if r.Method != "GET" || q.Get("method") != "filemetas" {
			return nil, false
		}
		id, path, name, body, link := 42, inPath, p.inboundName, p.inbound, "https://d.pcs.baidu.com/file/owned"
		if q.Get("fsids") == "[75]" && p.stored {
			p.outboundReads.Add(1)
			id, path, name, body, link = 75, outPath, baiduOwnedPairOutName, outBytes, "https://d.pcs.baidu.com/file/mounted-out"
		} else if q.Get("fsids") == "[76]" && p.laterStored {
			id, path, name, body, link = 76, laterPath, baiduOwnedLaterOutName, baiduOwnedLaterOut, "https://d.pcs.baidu.com/file/later-out"
		} else if q.Get("fsids") != "[42]" {
			return nil, false
		}
		response = fmt.Sprintf(`{"errno":0,"list":[{"fs_id":%d,"path":%q,"filename":%q,"isdir":0,"size":%d,"md5":"%x","dlink":%q}]}`, id, path, name, len(body), md5.Sum([]byte(body)), link)
	case "d.pcs.baidu.com/rest/2.0/pcs/superfile2":
		p.part.Add(1)
		path, body, uploadID := outPath, baiduOwnedPairOut, "mounted-owned"
		precreated, sent, stored := &p.precreated, &p.sent, &p.stored
		if p.outbound == "later-lost" && q.Get("path") == laterPath {
			path, body, uploadID = laterPath, baiduOwnedLaterOut, "later-owned"
			precreated, sent, stored = &p.laterPrecreated, &p.laterSent, &p.laterStored
		}
		if !writeGeneration || r.Method != "POST" || !*precreated || *sent || *stored ||
			q.Get("path") != path || q.Get("uploadid") != uploadID ||
			q.Get("method") != "upload" || q.Get("partseq") != "0" || q.Get("type") != "tmpfile" {
			return nil, false
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			return nil, false
		}
		data, err := io.ReadAll(io.LimitReader(file, 1024))
		_ = file.Close()
		if err != nil || string(data) != body {
			return nil, false
		}
		*sent = true
		if p.pcsWithoutErrno {
			response = fmt.Sprintf(`{"md5":"%x","request_id":2033381801001568557}`, md5.Sum(data))
		} else {
			response = fmt.Sprintf(`{"errno":0,"md5":"%x"}`, md5.Sum(data))
		}
	case "d.pcs.baidu.com/file/owned":
		if r.Method != "GET" {
			return nil, false
		}
		p.inboundBodies.Add(1)
		if p.beforeBody != nil {
			change := p.beforeBody
			p.beforeBody = nil
			if change() != nil {
				return nil, false
			}
		}
		response = p.inbound
	case "d.pcs.baidu.com/file/mounted-out":
		if r.Method != "GET" || !p.stored || (!writeGeneration && !(gen == 4 && p.coldComparison)) {
			return nil, false
		}
		p.outboundReads.Add(1)
		response = outBytes
	case "d.pcs.baidu.com/file/later-out":
		if r.Method != http.MethodGet || !p.laterStored || gen != 3 {
			return nil, false
		}
		response = baiduOwnedLaterOut
	default:
		return nil, false
	}
	return &http.Response{StatusCode: 200, ContentLength: int64(len(response)), Body: io.NopCloser(strings.NewReader(response))}, true
}

func (p *baiduOwnedPairProvider) writes() [3]int32 {
	return [3]int32{p.precreate.Load(), p.part.Load(), p.create.Load()}
}

func enrollBaiduOwnedMountedMedia(t *testing.T, app, root, user, password string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(root)
	if err != nil || real != root {
		t.Fatal("supplied owned mount must be canonical")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatal("supplied owned mount must be empty")
	}
	input := filepath.Join(filepath.Dir(app), "mounted-owner-input.json")
	raw, err := json.Marshal(map[string]string{"username": user, "password": password})
	if err != nil || os.WriteFile(input, raw, 0600) != nil {
		t.Fatal("prepare owner input")
	}
	local, err := core.OpenLocalIdentity(app, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	// A normal empty app-directory sibling is not a mount and cannot be adopted.
	decoy := filepath.Join(filepath.Dir(app), "not-a-mount")
	if err := os.Mkdir(decoy, 0700); err != nil {
		t.Fatal(err)
	}
	bad := local.EnrollOwnedFoldersWithMountedMedia(t.Context(), input, decoy, func(core.LocalFolderEnrollmentPlan) bool {
		t.Fatal("non-mount reached operator approval")
		return false
	})
	if bad == nil {
		t.Fatal("false mount was accepted")
	}
	if err := os.Remove(decoy); err != nil {
		t.Fatal(err)
	}
	if err = local.EnrollOwnedFoldersWithMountedMedia(t.Context(), input, root, func(plan core.LocalFolderEnrollmentPlan) bool {
		return plan.MediaRoot == root && plan.MediaProfile == fb.MountedFolderMediaProfile
	}); err != nil {
		t.Fatalf("real approved mounted media enrollment: %v", err)
	}
	if err := os.Remove(input); err != nil {
		t.Fatal(err)
	}
}

type baiduOwnedHTTPPair struct {
	saved core.BaiduPairPreset
	root  os.FileInfo
}

func listBaiduOwnedPairFolder(t *testing.T, c *deviceHTTPSClient, id, root string) fb.FolderListing {
	t.Helper()
	got := c.call(t, "/api/files/folders?parent="+id, nil)
	var list fb.FolderListing
	expected := ""
	if id != "root" && root != "" {
		expected = fb.MountedFolderMediaProfile
	}
	if got.status != http.StatusOK || json.Unmarshal(got.body, &list) != nil || list.Current.ID != id || list.MountedMedia != expected {
		t.Fatal("exact pair folder unavailable", got.status)
	}
	return list
}
func baiduHTTPPairTarget(l fb.FolderListing) cloudBatchTarget {
	return cloudBatchTarget{Parent: l.Current.ID, Revision: l.Current.Revision, Version: l.Version, Generation: l.Generation}
}
func baiduHTTPPairReview(domain, grant string) string {
	fingerprint := sha256.Sum256([]byte(grant))
	proof := sha256.New()
	_, _ = io.WriteString(proof, domain)
	_, _ = proof.Write(fingerprint[:])
	return hex.EncodeToString(proof.Sum(nil))
}

// Only the in-source fixture payload is safe to fingerprint in test output.
// A missing response is not proof of rollback. Never print transport errors,
// headers, arbitrary response bytes or names returned by the endpoint.
func baiduSeedReceipt(res *http.Response, transportErr error) (fb.Item, error) {
	return baiduSeedReceiptFor(res, transportErr, baiduOwnedPairOutName, baiduOwnedPairOut)
}

func baiduSeedReceiptFor(res *http.Response, transportErr error, expectedName, expectedBody string) (fb.Item, error) {
	status := 0
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(expectedBody)))
	fail := func(reason string) (fb.Item, error) {
		return fb.Item{}, fmt.Errorf("owned pair seed status=%d expected_bytes=%d expected_sha256=%s reason=%s", status, len(expectedBody), sum, reason)
	}
	if res != nil {
		status = res.StatusCode
	}
	if transportErr != nil || res == nil || res.Body == nil {
		return fail("transport")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, fb.MaxErrorBytes+1))
	if err != nil || len(raw) > fb.MaxErrorBytes {
		return fail("unreadable")
	}
	if status != http.StatusCreated {
		var problem fb.ErrorResponse
		if fb.DecodeExact(raw, &problem) == nil {
			return fail(problem.Code)
		}
		return fail("unrecognized")
	}
	var item fb.Item
	if fb.DecodeExact(raw, &item) != nil || item.Trashed || item.Name != expectedName ||
		item.Bytes != int64(len(expectedBody)) || item.SHA256 != sum {
		return fail("receipt-mismatch")
	}
	return item, nil
}

func TestBaiduOwnedPairSeedReceipt(t *testing.T) {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut)))
	for _, tc := range []struct {
		status int
		body   string
		reason string
	}{
		{503, `{"code":"files_storage_uncertain"}`, "files_storage_uncertain"},
		{503, `{"code":"private-test-marker"}`, "unrecognized"},
		{201, strings.Repeat("x", fb.MaxErrorBytes+1), "unreadable"},
		{201, fmt.Sprintf(`{"id":"f-%032d","name":%q,"bytes":%d,"sha256":"%064d","revision":1,"trashed":false}`, 1, baiduOwnedPairOutName, len(baiduOwnedPairOut), 0), "receipt-mismatch"},
		{0, "", "transport"},
	} {
		res := &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}
		var transportErr error
		if tc.status == 0 {
			res, transportErr = nil, fmt.Errorf("private-test-marker")
		}
		_, err := baiduSeedReceipt(res, transportErr)
		want := fmt.Sprintf("owned pair seed status=%d expected_bytes=%d expected_sha256=%s reason=%s", tc.status, len(baiduOwnedPairOut), sum, tc.reason)
		if err == nil || err.Error() != want {
			t.Fatalf("insufficient or unsafe diagnostic for %s", tc.reason)
		}
	}
}

func saveOriginalBaiduHTTPPair(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, root string) baiduOwnedHTTPPair {
	t.Helper()
	from := listBaiduOwnedPairFolder(t, c, "root", root)
	created := c.call(t, "/api/files/folders/create", fb.FolderCreateRequest{Parent: "root", ParentRevision: from.Current.Revision, Name: "定向-Owned pair", Version: from.Version, Generation: from.Generation})
	var f fb.FolderRecord
	if created.status != 201 || json.Unmarshal(created.body, &f) != nil || f.Parent != "root" || f.ID == "root" {
		t.Fatal("cannot create pair folder", created.status)
	}
	l := listBaiduOwnedPairFolder(t, c, f.ID, root)
	seed := seedBaiduLocal(t, c, l)
	var st struct {
		Grant string `json:"baiduDirectoryGrant"`
	}
	w := c.call(t, "/api/cloud-storage/baidu/status", nil)
	if w.status != 200 || json.Unmarshal(w.body, &st) != nil || len(st.Grant) != 43 {
		t.Fatal("no original grant")
	}
	l = listBaiduOwnedPairFolder(t, c, f.ID, root)
	if len(l.Items) != 1 || l.Items[0] != seed {
		t.Fatalf("owned pair seed status=201 expected_bytes=%d expected_sha256=%s reason=listing-mismatch", seed.Bytes, seed.SHA256)
	}
	response := c.call(t, "/api/cloud-storage/baidu/pair-preset/save", map[string]any{
		"id": "", "local": baiduHTTPPairTarget(l), "reviewedGrant": baiduHTTPPairReview(baiduPresetSaveReviewDomain, st.Grant),
	})
	var saved struct {
		Preset core.BaiduPairPreset `json:"preset"`
	}
	if response.status != 200 || json.Unmarshal(response.body, &saved) != nil || saved.Preset.ID == "" || saved.Preset.Local.ID != f.ID || saved.Preset.Remote != p.folder || p.writes() != ([3]int32{}) {
		t.Fatal("could not save untouched exact pair", response.status)
	}
	if root == "" {
		return baiduOwnedHTTPPair{saved: saved.Preset}
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	return baiduOwnedHTTPPair{saved.Preset, info}
}

func testBaiduColdPairFinish(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, original baiduOwnedHTTPPair, root, oldGrant string, authorize func(string) string, grant, revision func() string, retired string, exchanges, denied func() int32) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	w := c.call(t, base+"pair-preset", nil)
	var record struct {
		Preset core.BaiduPairPreset `json:"preset"`
	}
	if w.status != 200 || json.Unmarshal(w.body, &record) != nil || record.Preset != original.saved {
		t.Fatal("cold app lost or rebound the original pair", w.status)
	}
	if root != "" {
		info, err := os.Stat(root)
		if err != nil || original.root == nil || !os.SameFile(info, original.root) {
			t.Fatal("exact original mounted root was not retained")
		}
	} else if original.root != nil {
		t.Fatal("a mounted pair changed to an app-local library")
	}
	l := listBaiduOwnedPairFolder(t, c, record.Preset.Local.ID, root)
	if l.Current.ID != record.Preset.Local.ID || l.Current.Name != record.Preset.Local.Name || l.Current.Parent != record.Preset.Local.Parent {
		t.Fatal("cold app chose a different pair folder")
	}
	start := map[string]any{"remoteFolder": p.folder, "localSource": baiduHTTPPairTarget(l), "presetId": record.Preset.ID, "confirm": true,
		"reviewedGrant": baiduHTTPPairReview("happy:baidu:saved-pair-start:v1\x00", oldGrant)}
	// There is no post-consent baseline reset. Before the fresh Start the
	// only data-plane operations permitted are the original save's identity
	// lookup and the single rejected account lookup. Count OAuth separately.
	identityOnly := func(phase string, issued, lookups int32) {
		t.Helper()
		if exchanges() != issued || p.operations.Load() != lookups || p.uinfo.Load() != lookups ||
			p.roster.Load() != 0 || p.inboundBodies.Load() != 0 || denied() != 0 ||
			p.staleToken.Load() != 0 || p.writes() != ([3]int32{}) {
			t.Fatalf("%s: unexpected provider traffic (exchanges=%d operations=%d identity=%d denied=%d)",
				phase, exchanges(), p.operations.Load(), p.uinfo.Load(), denied())
		}
	}
	refuse := func(code string) {
		t.Helper()
		r := c.call(t, base+"pair-schedule/start", start)
		var failure struct {
			Code string `json:"code"`
		}
		if r.status != http.StatusConflict || json.Unmarshal(r.body, &failure) != nil || failure.Code != code {
			t.Fatal("expected exact pair start refusal", code, r.status)
		}
	}
	identityOnly("cold gateway before consent", 1, 1)
	refuse("cloud_storage_disconnected")
	identityOnly("retired authorization", 1, 1)
	wrongReview := authorize(retired)
	wrongRevision, wrongGrant := revision(), grant()
	if wrongGrant == oldGrant {
		t.Fatal("missing independently issued wrong-account grant")
	}
	identityOnly("wrong-account consent", 2, 1)
	refuse("baidu_preset_unavailable")
	identityOnly("old proof on wrong account", 2, 1)
	start["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:saved-pair-start:v1\x00", wrongGrant)
	refuse("baidu_preset_unavailable")
	identityOnly("wrong account rejected", 2, 2)
	if r := c.call(t, base+"disconnect", map[string]string{"revision": wrongRevision}); r.status != 200 {
		t.Fatal("disconnect wrong consent", r.status)
	}
	authorize(wrongReview)
	restoredRevision, restoredGrant := revision(), grant()
	if restoredGrant == oldGrant || restoredGrant == wrongGrant || restoredRevision == wrongRevision {
		t.Fatal("missing fresh original account consent")
	}
	if r := c.call(t, base+"disconnect", map[string]string{"revision": wrongRevision}); r.status != 409 ||
		!strings.Contains(string(r.body), "baidu_disconnect_review_required") || revision() != restoredRevision || grant() != restoredGrant {
		t.Fatal("late wrong-account disconnect affected restored consent", r.status)
	}
	refuse("baidu_preset_unavailable")
	identityOnly("wrong-account proof on restored account", 3, 2)
	again := listBaiduOwnedPairFolder(t, c, l.Current.ID, root)
	if baiduHTTPPairTarget(again) != baiduHTTPPairTarget(l) || len(again.Items) != 1 ||
		again.Items[0].Name != baiduOwnedPairOutName || again.Items[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut))) {
		t.Fatal("refused starts changed the original local target or contents")
	}
	if p.compareOnly {
		// Both retired grants used the same remote path. The explicit new
		// consent and the old local folder are both required to compare.
		api := base + "compare"
		body := map[string]string{"folder": again.Current.ID}
		before := p.operations.Load()
		for _, stale := range []string{"", oldGrant, wrongGrant} {
			if stale != "" {
				body["grant"] = stale
			}
			if got := c.call(t, api, body); got.status != http.StatusPreconditionFailed || p.operations.Load() != before {
				t.Fatal("stale directory reached provider", got.status)
			}
		}
		body["grant"] = restoredGrant
		got := c.call(t, api, body)
		var comparison struct {
			Source      string
			Destination string
			Rows        []struct{ Name, Result string }
		}
		if got.status != http.StatusOK || json.Unmarshal(got.body, &comparison) != nil ||
			comparison.Source != again.Current.Name || comparison.Destination != p.folder ||
			len(comparison.Rows) != 1 || comparison.Rows[0].Name != baiduOwnedPairOutName ||
			comparison.Rows[0].Result != "not-visible" || p.operations.Load() != before+2 {
			t.Fatal("fresh comparison did not use exactly two read-only roster checks", got.status)
		}
		p.expireCompare.Store(true)
		if got := c.call(t, api, body); got.status != http.StatusGone || p.operations.Load() != before+3 {
			t.Fatal("expired directory authorization did not stop comparison", got.status)
		}
		if got := c.call(t, api, body); got.status != http.StatusNotFound || p.operations.Load() != before+3 ||
			p.writes() != ([3]int32{}) || p.inboundBodies.Load() != 0 || denied() != 0 {
			t.Fatal("comparison retried or reached a retired account", got.status)
		}
		return
	}
	start["localSource"] = baiduHTTPPairTarget(again)
	start["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:saved-pair-start:v1\x00", restoredGrant)
	if p.outbound == "changed" {
		// A failed saved-pair preview cannot take ownership of this lease.
		p.changeUK.Store(true)
		refuse("baidu_preset_unavailable")
		p.changeUK.Store(false)
		identityOnly("wrong account rejected before publication", 3, 3)
	}
	if p.unsavedPair {
		// Reuse the same local library and approved scope without leaving
		// a saved account binding for the recovery handler to consult.
		if r := c.call(t, base+"pair-preset/forget", map[string]string{"id": record.Preset.ID}); r.status != http.StatusOK {
			t.Fatal("could not remove the saved binding", r.status)
		}
		delete(start, "presetId")
		start["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:scheduled-pair:v1\x00", restoredGrant)
		if p.outbound == "changed" {
			identityOnly("choosing after refused account", 3, 3)
		} else {
			identityOnly("explicitly choosing the unsaved pair", 3, 2)
		}
	}
	if p.outbound != "" {
		testBaiduColdOutbound(t, c, p, baiduHTTPPairTarget(again), restoredGrant, oldGrant, denied)
		if p.outbound == "changed" {
			// The old tab still knows a valid grant. Neither job direction
			// may rebind that grant to the new account, even without a poll.
			reviewBaiduOwnedSchedule(t, c, "pair-schedule", start)
			refuse("baidu_schedule_account_changed")
			identityOnly("stale pair on original grant", 3, 12)
			if r := c.call(t, base+"disconnect", map[string]string{"revision": restoredRevision}); r.status != 200 {
				t.Fatal("could not retire original grant", r.status)
			}
			fresh := authorize(restoredGrant)
			if fresh == restoredGrant || fresh != grant() {
				t.Fatal("consent did not replace the lease")
			}
			refuse("baidu_schedule_review_changed")
			identityOnly("fresh grant without new Start", 4, 12)
			// Fresh consent can deliberately choose the new account.
			// Flip back to the original only after admission, before data.
			start["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:scheduled-pair:v1\x00", fresh)
			refuse("baidu_schedule_account_review_required")
			reviewBaiduOwnedSchedule(t, c, "pair-schedule", start)
			p.flipAfterAdmission.Store(true)
			if r := c.call(t, base+"pair-schedule/start", start); r.status != http.StatusOK {
				t.Fatal("freshly approved pair inherited an old pin", r.status)
			}
			stopBy := time.Now().Add(5 * time.Second)
			for {
				r := c.call(t, base+"pair-schedule/status", nil)
				var st storageScheduleStatus
				if r.status != http.StatusOK || json.Unmarshal(r.body, &st) != nil || time.Now().After(stopBy) {
					t.Fatal("pair did not drain")
				}
				if !st.Active && !st.PresetLocked {
					if st.State != "pair-account-changed" || st.Rounds != 1 || st.CheckUploadName != "" {
						t.Fatal("pair lost the second account change", st.State)
					}
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			identityOnly("new pair after explicit consent", 4, 15)
			start["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:scheduled-upload:v1\x00", fresh)
			reviewBaiduOwnedSchedule(t, c, "upload-schedule", start)
			if r := c.call(t, base+"upload-schedule/start", start); r.status != http.StatusConflict ||
				!strings.Contains(string(r.body), "baidu_schedule_account_changed") {
				t.Fatal("outbound schedule rebound the new pair grant", r.status)
			}
			identityOnly("stale upload on new grant", 4, 17)
		}
		return
	}
	if p.unsavedPair {
		reviewBaiduOwnedSchedule(t, c, "pair-schedule", start)
		p.changeUK.Store(true)
		refuse("baidu_schedule_account_changed")
		p.changeUK.Store(false)
		refuse("baidu_schedule_account_review_required")
		identityOnly("account changed between review and pair start", 3, 4)
		reviewBaiduOwnedSchedule(t, c, "pair-schedule", start)
	}
	if r := c.call(t, base+"pair-schedule/start", start); r.status != 200 {
		t.Fatal("original pair Start refused", r.status, string(r.body))
	}
	wantUploaded := 1
	if p.loseCreateReply {
		checkBaiduLostCreate(t, c, p, restoredGrant, wrongGrant)
		// An explicit fresh review may now fill the missing import. It
		// must neither replay the upload nor count the lost write as new.
		fresh := listBaiduOwnedPairFolder(t, c, again.Current.ID, root)
		if baiduHTTPPairTarget(fresh) != baiduHTTPPairTarget(again) || len(fresh.Items) != 1 {
			t.Fatal("unconfirmed upload or comparison changed the local folder")
		}
		start["localSource"] = baiduHTTPPairTarget(fresh)
		if p.unsavedPair {
			reviewBaiduOwnedSchedule(t, c, "pair-schedule", start)
		}
		if r := c.call(t, base+"pair-schedule/start", start); r.status != 200 {
			t.Fatal("fresh explicitly reviewed start refused", r.status)
		}
		wantUploaded = 0
	}
	var st storageScheduleStatus
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
poll:
	for {
		select {
		case <-ctx.Done():
			t.Fatalf("scheduled pair did not reach its no-op round: %+v", st)
		case <-timer.C:
			r := c.call(t, base+"pair-schedule/status", nil)
			if r.status != 200 || json.Unmarshal(r.body, &st) != nil {
				t.Fatal("pair status unavailable", r.status)
			}
			if st.Rounds >= 2 && st.State == "complete" {
				break poll
			}
			if !st.Active {
				t.Fatalf("pair stopped early: %+v", st)
			}
		}
	}
	if st.State != "complete" || st.TotalUploaded != wantUploaded || st.TotalImported != 1 || st.Uploaded != 0 || st.Imported != 0 ||
		exchanges() != 3 || p.inboundBodies.Load() != 1 || p.writes() != ([3]int32{1, 1, 1}) || p.staleToken.Load() != 0 || denied() != 0 {
		t.Fatalf("unexpected pair transfer, replay or credential use: %+v", st)
	}
	if len(st.StopJob) != 64 {
		t.Fatal("missing exact pair stop selector")
	}
	if r := c.call(t, base+"pair-schedule/stop", map[string]string{"job": st.StopJob}); r.status != 200 {
		t.Fatal("pair stop failed", r.status)
	}
	l = listBaiduOwnedPairFolder(t, c, l.Current.ID, root)
	expected := map[string]string{p.inboundName: p.inbound, baiduOwnedPairOutName: baiduOwnedPairOut}
	if len(l.Items) != len(expected) {
		t.Fatal("cold pair changed item count", len(l.Items))
	}
	for _, item := range l.Items {
		body, ok := expected[item.Name]
		sha := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
		if !ok || item.SHA256 != sha {
			t.Fatal("exact retained/imported pair bytes missing", item.Name)
		}
		delete(expected, item.Name)
		r := c.call(t, "/api/files/folders/download", map[string]any{"parent": l.Current.ID, "fileId": item.ID, "revision": item.Revision, "sha256": sha})
		if r.status != 200 || string(r.body) != body {
			t.Fatal("exact pair TLS download failed", r.status)
		}
	}
	if r := c.call(t, base+"disconnect", map[string]string{"revision": restoredRevision}); r.status != 200 {
		t.Fatal("disconnect final owned grant", r.status)
	}
}

func checkBaiduLostCreate(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, grant, retired string) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	status := func() storageScheduleStatus {
		t.Helper()
		r := c.call(t, base+"pair-schedule/status", nil)
		var st storageScheduleStatus
		if r.status != 200 || json.Unmarshal(r.body, &st) != nil {
			t.Fatal("cannot read stopped pair", r.status)
		}
		return st
	}
	if b := p.createBarrier; b != nil {
		func() {
			defer close(b.release)
			select {
			case <-b.stored:
			case <-time.After(5 * time.Second):
				t.Fatal("provider never received the scheduled create")
			}
			before := p.operations.Load()
			// A next-round timer is armed only after a successful round.
			// Let two nominal periods elapse before losing the first reply.
			time.Sleep(2 * baiduColdRoundInterval)
			busy := status()
			if !busy.Active || !busy.PresetLocked || busy.State != "scanning" || busy.Rounds != 0 ||
				busy.Next != nil || busy.CheckUploadName != "" || busy.CheckUploadReceiptRevision != "" ||
				p.operations.Load() != before || p.writes() != ([3]int32{1, 1, 1}) || p.inboundBodies.Load() != 0 {
				t.Fatalf("another round or premature receipt during create: %+v", busy)
			}
		}()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	st := status()
	for st.Active || st.PresetLocked {
		select {
		case <-ctx.Done():
			t.Fatal("lost create did not drain")
		case <-time.After(20 * time.Millisecond):
			st = status()
		}
	}
	if st.State != "check-remote" || st.Next != nil || st.Rounds != 1 || st.TotalUploaded != 0 || st.TotalImported != 0 ||
		st.CheckUploadName != baiduOwnedPairOutName || len(st.CheckUploadReceiptRevision) != 48 ||
		len(st.PairRows) != 2 || st.PairRows[0] != (storageSchedulePairRow{baiduOwnedPairOutName, "upload", "unknown"}) ||
		st.PairRows[1] != (storageSchedulePairRow{p.inboundName, "import", "not-started"}) {
		t.Fatalf("lost create was not available for scoped read-only reconciliation: %+v", st)
	}
	if p.createBarrier != nil {
		before := p.operations.Load()
		time.Sleep(2 * baiduColdRoundInterval)
		idle := status()
		if idle.Active || idle.PresetLocked || idle.State != "check-remote" || idle.Next != nil || idle.Rounds != 1 ||
			idle.CheckUploadReceiptRevision != st.CheckUploadReceiptRevision || idle.CheckUploadName != st.CheckUploadName ||
			p.operations.Load() != before || p.writes() != ([3]int32{1, 1, 1}) || p.inboundBodies.Load() != 0 {
			t.Fatalf("automatic retry or lost receipt after drain: %+v", idle)
		}
	}
	proof := fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut)))
	review := func(g, revision, sum string, want int) {
		t.Helper()
		before := p.operations.Load()
		reply := c.call(t, base+"verify-pair-receipt", map[string]any{"name": baiduOwnedPairOutName,
			"size": len(baiduOwnedPairOut), "sha256": sum, "grant": g, "receiptRevision": revision})
		if reply.status != want {
			t.Fatal("incorrect receipt admission", reply.status, want)
		}
		if want != http.StatusOK {
			if p.operations.Load() != before {
				t.Fatal("rejected proof reached the provider")
			}
			return
		}
		var result struct {
			Result string `json:"result"`
		}
		if json.Unmarshal(reply.body, &result) != nil || result.Result != "equal" || p.operations.Load() == before {
			t.Fatal("missing exact readback")
		}
	}
	review(retired, st.CheckUploadReceiptRevision, proof, http.StatusPreconditionFailed)
	other := strings.Repeat("a", 48)
	if st.CheckUploadReceiptRevision == other {
		other = strings.Repeat("b", 48)
	}
	review(grant, other, proof, http.StatusPreconditionFailed)
	review(grant, st.CheckUploadReceiptRevision, strings.Repeat("0", 64), http.StatusUnprocessableEntity)
	if p.unsavedPair {
		// Keep grant, path, roster, revision and stored bytes identical.
		// Only the provider's account has changed since the upload.
		before, identities := p.operations.Load(), p.uinfo.Load()
		p.changeUK.Store(true)
		reply := c.call(t, base+"verify-pair-receipt", map[string]any{
			"name": baiduOwnedPairOutName, "size": len(baiduOwnedPairOut), "sha256": proof,
			"grant": grant, "receiptRevision": st.CheckUploadReceiptRevision})
		p.changeUK.Store(false)
		var failure map[string]any
		if reply.status != http.StatusPreconditionFailed || json.Unmarshal(reply.body, &failure) != nil ||
			len(failure) != 1 || failure["code"] != "baidu_recovery_account_unverified" ||
			p.operations.Load() != before+1 || p.uinfo.Load() != identities+1 {
			t.Fatal("wrong account reached a roster, file or stale comparison", reply.status, p.operations.Load()-before)
		}
	}
	identities := p.uinfo.Load()
	review(grant, st.CheckUploadReceiptRevision, proof, http.StatusOK)
	if p.unsavedPair && p.uinfo.Load() != identities+2 {
		t.Fatal("fresh explicit comparison did not pin the account before and after reading")
	}
	after := status()
	if after.Active || after.State != st.State || after.CheckUploadReceiptRevision != st.CheckUploadReceiptRevision ||
		after.TotalUploaded != 0 || after.TotalImported != 0 || p.writes() != ([3]int32{1, 1, 1}) || p.inboundBodies.Load() != 0 {
		t.Fatal("read-only comparison retried or acknowledged the missing result")
	}
}

func TestBaiduScheduledAccountReviewScope(t *testing.T) {
	now := time.Unix(12345, 0)
	scope := baiduScheduledWriteScope{
		session: sha256.Sum256([]byte("owner session")), grant: sha256.Sum256([]byte("directory grant")),
		actor: "owner", epoch: "first", authVersion: 4, remote: "/approved", direction: baiduUploadSchedule,
		local: cloudBatchTarget{Parent: "one", Revision: 2, Version: 3, Generation: 7},
		media: baiduPairPlacement{observed: true},
	}
	id := strings.Repeat("c", 48)
	v := &baiduScheduledWriteReview{scope: scope, id: id, until: now.Add(2 * time.Minute)}
	if !v.matches(scope, id, now) || v.matches(scope, id, v.until) || v.matches(scope, strings.Repeat("d", 48), now) {
		t.Fatal("wrong expiry or selector check")
	}
	for _, change := range []func(*baiduScheduledWriteScope){
		func(q *baiduScheduledWriteScope) { q.actor = "other" },
		func(q *baiduScheduledWriteScope) { q.session[0]++ },
		func(q *baiduScheduledWriteScope) { q.authVersion++ },
		func(q *baiduScheduledWriteScope) { q.epoch = "second" },
		func(q *baiduScheduledWriteScope) { q.direction = baiduPairSchedule },
		func(q *baiduScheduledWriteScope) { q.grant[0]++ },
		func(q *baiduScheduledWriteScope) { q.remote += "/child" },
		func(q *baiduScheduledWriteScope) { q.local.Parent = "two" },
		func(q *baiduScheduledWriteScope) { q.local.Revision++ },
		func(q *baiduScheduledWriteScope) { q.local.Version++ },
		func(q *baiduScheduledWriteScope) { q.local.Generation++ },
		func(q *baiduScheduledWriteScope) { q.media.observed = false },
	} {
		other := scope
		change(&other)
		if v.matches(other, id, now) {
			t.Fatal("review crossed its original scope")
		}
	}
	v.reserved = true
	if v.matches(scope, id, now) || (*baiduScheduledWriteReview)(nil).matches(scope, id, now) {
		t.Fatal("consumed or missing review accepted")
	}
}

// Capture the grant-bound indicator from the same HTTPS listing as the
// reviewed counters, never from an account status or a subsequent poll.
func baiduListedObservation(t *testing.T, c *deviceHTTPSClient, target cloudBatchTarget) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.origin+"/api/files/folders?parent="+target.Parent, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Happy-Session", c.stamp)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Origin", c.origin)
	response, err := c.client.Do(req)
	if err != nil {
		t.Fatal("listing unavailable")
	}
	defer response.Body.Close()
	observation := response.Header.Get("X-Happy-Folder-Observation")
	var listing fb.FolderListing
	if response.StatusCode != 200 || response.TLS == nil || len(observation) != 64 || json.NewDecoder(response.Body).Decode(&listing) != nil || baiduHTTPPairTarget(listing) != target {
		t.Fatal("missing original listing evidence", response.StatusCode)
	}
	return observation
}

// Review only the selected account and folder. No authority is inferred
// from a known grant or from an earlier Start in the same browser.
func reviewBaiduOwnedSchedule(t *testing.T, c *deviceHTTPSClient, route string, body map[string]any) {
	t.Helper()
	delete(body, "accountReview")
	body["localObservation"] = baiduListedObservation(t, c, body["localSource"].(cloudBatchTarget))
	reply := c.call(t, "/api/cloud-storage/baidu/"+route+"/review", body)
	delete(body, "localObservation")
	var result map[string]string
	if reply.status != http.StatusOK || json.Unmarshal(reply.body, &result) != nil || len(result) != 1 || len(result["accountReview"]) != 48 {
		t.Fatal("missing private one-use schedule review", reply.status)
	}
	if _, err := hex.DecodeString(result["accountReview"]); err != nil {
		t.Fatal("invalid schedule review")
	}
	body["accountReview"] = result["accountReview"]
}

// Start an unsaved outbound timer on the recovered library. A valid grant
// can outlive a change of account; no data may be sent under that change.
func testBaiduColdOutbound(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, target cloudBatchTarget, grant, retired string, denied func() int32) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	const domain = "happy:baidu:scheduled-upload:v1\x00"
	payload := map[string]any{"remoteFolder": p.folder, "localSource": target, "confirm": true, "reviewedGrant": baiduHTTPPairReview(domain, retired)}
	before := p.operations.Load()
	start := func(status int) {
		t.Helper()
		if r := c.call(t, base+"upload-schedule/start", payload); r.status != status {
			t.Fatal("unexpected outbound start", r.status, string(r.body))
		}
	}
	start(http.StatusConflict)
	payload["reviewedGrant"] = baiduHTTPPairReview(domain, grant)
	stale := target
	stale.Revision++
	payload["localSource"] = stale
	start(http.StatusConflict)
	if p.operations.Load() != before {
		t.Fatal("retired grant or stale local selection reached provider")
	}
	payload["localSource"] = target
	reviewBaiduOwnedSchedule(t, c, "upload-schedule", payload)
	ticket := payload["accountReview"]
	delete(payload, "accountReview")
	start(http.StatusConflict)
	payload["accountReview"] = strings.Repeat("x", 48)
	start(http.StatusConflict)
	payload["accountReview"] = ticket
	payload["reviewedGrant"] = baiduHTTPPairReview("happy:baidu:scheduled-pair:v1\x00", grant)
	if r := c.call(t, base+"pair-schedule/start", payload); r.status != http.StatusConflict ||
		!strings.Contains(string(r.body), "baidu_schedule_account_review_required") {
		t.Fatal("cross-direction receipt reached admission", r.status)
	}
	payload["reviewedGrant"] = baiduHTTPPairReview(domain, grant)
	if p.operations.Load() != before+1 || p.uinfo.Load() != before+1 || p.roster.Load() != 0 || p.writes() != ([3]int32{}) {
		t.Fatal("preview was not a single identity read")
	}
	if p.outbound == "changed" {
		p.changeUK.Store(true)
		if r := c.call(t, base+"upload-schedule/start", payload); r.status != http.StatusConflict ||
			!strings.Contains(string(r.body), "baidu_schedule_account_changed") {
			t.Fatal("account changed between preview and first Start", r.status)
		}
		p.changeUK.Store(false)
		start(http.StatusConflict)
		if p.operations.Load() != before+2 || p.uinfo.Load() != before+2 || p.roster.Load() != 0 || p.writes() != ([3]int32{}) {
			t.Fatal("failed preview was replayed")
		}
		reviewBaiduOwnedSchedule(t, c, "upload-schedule", payload)
	}
	before = p.operations.Load()
	p.flipAfterAdmission.Store(p.outbound == "changed")
	start(http.StatusOK)
	status := func() storageScheduleStatus {
		t.Helper()
		r := c.call(t, base+"upload-schedule/status", nil)
		var st storageScheduleStatus
		if r.status != 200 || json.Unmarshal(r.body, &st) != nil {
			t.Fatal("cannot read outbound timer", r.status)
		}
		return st
	}
	if p.outbound == "later-lost" {
		wait := func(done func(storageScheduleStatus) bool) storageScheduleStatus {
			t.Helper()
			for until := time.Now().Add(5 * time.Second); ; {
				got := status()
				if done(got) {
					return got
				}
				if time.Now().After(until) {
					t.Fatalf("outbound receipt did not reach expected phase: %+v", got)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		first := wait(func(got storageScheduleStatus) bool { return got.State == "complete" && got.Copied == 1 && got.Active })
		if p.writes() != ([3]int32{1, 1, 1}) {
			t.Fatalf("first upload wasn't confirmed exactly once: %+v", first)
		}
		_ = seedBaiduLocalFile(t, c, listBaiduOwnedPairFolder(t, c, target.Parent, ""), baiduOwnedLaterOutName, baiduOwnedLaterOut)
		pending := wait(func(got storageScheduleStatus) bool {
			return got.State == "check-remote" && !got.Active && got.CheckUploadReceiptRevision != ""
		})
		if first.TotalUploaded != 1 || pending.TotalUploaded != 1 || pending.Uploaded != 0 || pending.Copied != 0 || pending.Next != nil ||
			pending.CheckUploadName != baiduOwnedLaterOutName || pending.Rounds <= first.Rounds || p.writes() != ([3]int32{2, 2, 2}) || p.inboundBodies.Load() != 0 {
			t.Fatalf("later uncertainty lost the earlier verified upload or counted itself: first=%+v pending=%+v", first, pending)
		}
		before := p.operations.Load()
		time.Sleep(2 * baiduColdRoundInterval)
		if got := status(); got.CheckUploadReceiptRevision != pending.CheckUploadReceiptRevision || got.TotalUploaded != 1 ||
			got.Rounds != pending.Rounds || p.operations.Load() != before {
			t.Fatalf("stopped task replayed after later lost reply: %+v", got)
		}
		proof := map[string]any{"name": baiduOwnedPairOutName, "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut))),
			"size": len(baiduOwnedPairOut), "grant": grant, "receiptRevision": pending.CheckUploadReceiptRevision}
		if w := c.call(t, base+"verify-upload-receipt", proof); w.status != 422 || p.operations.Load() != before {
			t.Fatal("first confirmed file inherited pending second-file action", w.status)
		}
		proof["name"], proof["size"], proof["sha256"] = baiduOwnedLaterOutName, len(baiduOwnedLaterOut), fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedLaterOut)))
		var verified struct{ Result string }
		w := c.call(t, base+"verify-upload-receipt", proof)
		if w.tls == 0 || w.status != 200 || json.Unmarshal(w.body, &verified) != nil || verified.Result != "equal" {
			t.Fatal("second original lost receipt was not independently verified read-only", w.status)
		}
		if got := status(); got.State != "check-remote" || got.TotalUploaded != 1 || got.Uploaded != 0 ||
			got.CheckUploadReceiptRevision != pending.CheckUploadReceiptRevision || p.writes() != ([3]int32{2, 2, 2}) || denied() != 0 {
			t.Fatal("read-only match was recounted or replayed", got)
		}
		return
	}
	stopBy := time.Now().Add(5 * time.Second)
	st := status()
	for st.Active || (st.State == "check-remote" && st.CheckUploadReceiptRevision == "") {
		if time.Now().After(stopBy) {
			t.Fatal("outbound timer did not terminate")
		}
		time.Sleep(20 * time.Millisecond)
		st = status()
	}
	if st.Next != nil || st.Copied != 0 || st.Rounds != 1 || p.inboundBodies.Load() != 0 || p.staleToken.Load() != 0 || denied() != 0 {
		t.Fatalf("invalid outbound terminal receipt: %+v", st)
	}
	if p.outbound == "changed" {
		if st.CheckUploadName != "" || p.operations.Load() != before+2 || p.roster.Load() != 0 || p.writes() != ([3]int32{}) {
			t.Fatalf("new account reached scheduled transfer: %+v", st)
		}
		start(http.StatusConflict)
		if p.operations.Load() != before+2 {
			t.Fatal("published review reused")
		}
		reviewBaiduOwnedSchedule(t, c, "upload-schedule", payload)
		if r := c.call(t, base+"upload-schedule/start", payload); r.status != http.StatusConflict ||
			!strings.Contains(string(r.body), "baidu_schedule_account_changed") {
			t.Fatal("same grant rebound to a different account", r.status)
		}
		if st.State != "upload-account-changed" || status().State != st.State || p.operations.Load() != before+4 {
			t.Fatal("new attempt replaced the account-change receipt", st.State)
		}
		return
	}
	if st.State != "check-remote" || st.CheckUploadName != baiduOwnedPairOutName || len(st.CheckUploadReceiptRevision) != 48 || p.uinfo.Load() <= before || p.writes() != ([3]int32{1, 1, 1}) {
		t.Fatalf("lost upload reply not scoped to original file: %+v", st)
	}
	const route = base + "verify-upload-receipt"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut)))
	proof := map[string]any{"name": baiduOwnedPairOutName, "sha256": digest, "size": len(baiduOwnedPairOut), "grant": retired, "receiptRevision": st.CheckUploadReceiptRevision}
	before = p.operations.Load()
	reject := func(path string, want int) {
		t.Helper()
		r := c.call(t, path, proof)
		if r.status != want || p.operations.Load() != before {
			t.Fatal("rejected outbound receipt reached provider or wrong status", r.status, want)
		}
	}
	reject(route, http.StatusPreconditionFailed)
	proof["grant"] = grant
	reject(base+"verify-pair-receipt", http.StatusPreconditionFailed)
	proof["sha256"] = strings.Repeat("0", 64)
	reject(route, http.StatusUnprocessableEntity)
	proof["sha256"] = digest
	delete(proof, "receiptRevision")
	reject(route, http.StatusPreconditionFailed)
	proof["receiptRevision"] = strings.Repeat("0", 48)
	if st.CheckUploadReceiptRevision == proof["receiptRevision"] {
		proof["receiptRevision"] = strings.Repeat("1", 48)
	}
	reject(route, http.StatusPreconditionFailed)
	proof["receiptRevision"] = st.CheckUploadReceiptRevision
	identities := p.uinfo.Load()
	p.changeUK.Store(true)
	wrong := c.call(t, route, proof)
	p.changeUK.Store(false)
	var failure map[string]string
	if wrong.status != http.StatusPreconditionFailed || json.Unmarshal(wrong.body, &failure) != nil ||
		len(failure) != 1 || failure["code"] != "baidu_recovery_account_unverified" ||
		p.operations.Load() != before+1 || p.uinfo.Load() != identities+1 {
		t.Fatal("another account reached a listing or byte comparison", wrong.status)
	}
	var result struct{ Result string }
	if r := c.call(t, route, proof); r.status != 200 || json.Unmarshal(r.body, &result) != nil || result.Result != "equal" || p.uinfo.Load() != identities+3 {
		t.Fatal("fresh read-only verification failed", r.status)
	}
	if after := status(); after.Active || after.Next != nil || after.State != st.State || after.CheckUploadName != st.CheckUploadName || after.CheckUploadReceiptRevision != st.CheckUploadReceiptRevision || after.Copied != 0 || after.Rounds != 1 || p.writes() != ([3]int32{1, 1, 1}) || denied() != 0 {
		t.Fatalf("read-only check changed the outbound timer: %+v", after)
	}
}

func seedBaiduLocal(t *testing.T, c *deviceHTTPSClient, l fb.FolderListing) fb.Item {
	t.Helper()
	return seedBaiduLocalFile(t, c, l, baiduOwnedPairOutName, baiduOwnedPairOut)
}

func seedBaiduLocalFile(t *testing.T, c *deviceHTTPSClient, l fb.FolderListing, name, body string) fb.Item {
	t.Helper()
	wire, err := json.Marshal(fb.FolderUploadRequest{Parent: l.Current.ID, ParentRevision: l.Current.Revision, Name: name, Version: l.Version, Generation: l.Generation})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.origin+"/api/files/folders/upload", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", c.origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-Happy-Session", c.stamp)
	req.Header.Set("X-Happy-Folder-Upload", base64.RawURLEncoding.EncodeToString(wire))
	req.Header.Set("Content-Type", "application/octet-stream")
	response, requestErr := c.client.Do(req)
	seed, err := baiduSeedReceiptFor(response, requestErr, name, body)
	if err != nil {
		t.Fatal(err)
	}

	return seed
}

func moveBaiduAppLibrary(t *testing.T, dir, from, to string) {
	t.Helper()
	if err := renameBaiduAppLibrary(dir, from, to); err != nil {
		t.Fatal(err)
	}
}
func renameBaiduAppLibrary(dir, from, to string) error {
	for _, name := range []string{"file-folders-enrolled-v1.json", "private-folders-v1"} {
		if err := os.Rename(filepath.Join(dir, from+name), filepath.Join(dir, to+name)); err != nil {
			return err
		}
	}
	return nil
}

func TestBaiduOrdinaryLibraryHTTPS(t *testing.T) {
	for _, route := range []string{"upload", "pair", "inbound", "single", "batch"} {
		t.Run(route, func(t *testing.T) {
			testBaiduOwnedColdHTTPFreshGrant(t, false, &baiduColdLibrary{appLocal: true, libraryRoute: route, loseCreateReply: true})
		})
	}
}

func testBaiduAppLibrarySwap(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, dir, route string) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/"
	swap := func() {
		moveBaiduAppLibrary(t, dir, "", "holding-")
		moveBaiduAppLibrary(t, dir, "spare-", "")
		moveBaiduAppLibrary(t, dir, "holding-", "spare-")
	}
	seed := func() cloudBatchTarget {
		seedBaiduLocal(t, c, listBaiduOwnedPairFolder(t, c, "root", ""))
		return baiduHTTPPairTarget(listBaiduOwnedPairFolder(t, c, "root", ""))
	}
	first := seed()
	swap()
	if seed() != first {
		t.Fatal("counter controls differ")
	}
	swap()
	var status struct {
		Grant string `json:"baiduDirectoryGrant"`
	}
	if r := c.call(t, base+"status", nil); r.status != 200 || json.Unmarshal(r.body, &status) != nil || len(status.Grant) != 43 {
		t.Fatal("no grant")
	}
	if route == "batch" {
		testBaiduBatchLibrary(t, c, p, first, dir, swap)
		return
	}
	if route == "single" {
		testBaiduSingleLibrary(t, c, p, first, dir, swap)
		return
	}
	if route == "inbound" {
		testBaiduInboundLibrary(t, c, p, first, status.Grant, swap)
		return
	}
	schedule := route + "-schedule"
	input := map[string]any{"remoteFolder": p.folder, "localSource": first, "confirm": true, "reviewedGrant": baiduHTTPPairReview("happy:baidu:scheduled-"+route+":v1\x00", status.Grant)}
	// Only the registration changes: same session, grant, name, bytes and
	// catalog counters. Neither a legacy review nor the old listing may
	// silently acquire an account ticket for the replacement.
	listed := baiduListedObservation(t, c, first)
	before := p.operations.Load()
	swap()
	if baiduListedObservation(t, c, first) == listed {
		t.Fatal("not distinct registrations")
	}
	refuse := func() {
		t.Helper()
		if r := c.call(t, base+schedule+"/review", input); r.status != 409 || !strings.Contains(string(r.body), "baidu_schedule_review_changed") || p.operations.Load() != before {
			t.Fatal("wrong library reached account review", r.status, p.operations.Load()-before)
		}
	}
	refuse()
	input["localObservation"] = listed
	refuse()
	input["localObservation"] = "malformed"
	refuse()
	delete(input, "localObservation")
	swap()
	reviewBaiduOwnedSchedule(t, c, schedule, input)
	before = p.operations.Load()
	swap()
	if r := c.call(t, base+schedule+"/start", input); r.status != 409 || p.operations.Load() != before {
		t.Fatal("replacement library consumed original account review", r.status, p.operations.Load()-before)
	}
	swap()
	// Hold the first fixture roster reply after admission, then switch
	// libraries before the worker can authorize any write.
	gate := &baiduCreateBarrier{stored: make(chan struct{}), release: make(chan struct{})}
	p.mu.Lock()
	p.firstList = gate
	p.mu.Unlock()
	run := func(change bool) (st storageScheduleStatus) {
		t.Helper()
		reviewBaiduOwnedSchedule(t, c, schedule, input)
		if r := c.call(t, base+schedule+"/start", input); r.status != 200 {
			t.Fatal("original start", r.status)
		}

		if change {
			select {
			case <-gate.stored:
				swap()
				close(gate.release)
			case <-time.After(5 * time.Second):
				t.Fatal("missing first roster")
			}
		}
		deadline := time.Now().Add(4 * time.Second)
		for {
			if r := c.call(t, base+schedule+"/status", nil); r.status != 200 || json.Unmarshal(r.body, &st) != nil || time.Now().After(deadline) {
				t.Fatal("missing drain")
			}
			if !st.Active && (st.State != "check-remote" || st.CheckUploadReceiptRevision != "") {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}

		return st
	}
	if stopped := run(true); stopped.Active || stopped.Next != nil || stopped.Rounds != 1 || p.writes() != ([3]int32{}) || p.inboundBodies.Load() != 0 {
		t.Fatal("worker did not stop on replacement", stopped.State, p.writes())
	}
	swap()
	st := run(false)
	if st.State != "check-remote" || len(st.CheckUploadReceiptRevision) != 48 || p.writes() != ([3]int32{1, 1, 1}) {
		t.Fatal("missing lost receipt", st.State)
	}
	proof := map[string]any{"name": baiduOwnedPairOutName, "size": len(baiduOwnedPairOut), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(baiduOwnedPairOut))), "grant": status.Grant, "receiptRevision": st.CheckUploadReceiptRevision}
	action := base + "verify-" + route + "-receipt"
	before = p.operations.Load()
	swap()
	if r := c.call(t, action, proof); r.status != 412 || p.operations.Load() != before {
		t.Fatal("receipt crossed libraries", r.status, p.operations.Load()-before)
	}
	swap()
	var result struct{ Result string }
	if r := c.call(t, action, proof); r.status != 200 || json.Unmarshal(r.body, &result) != nil || result.Result != "equal" || p.writes() != ([3]int32{1, 1, 1}) {
		t.Fatal("original library did not recover read-only", r.status)
	}
}

// Exercise the first listing, admission and actual placement independently.
// Both owned libraries have matching counters and an identical seed file.
func testBaiduInboundLibrary(t *testing.T, c *deviceHTTPSClient, p *baiduOwnedPairProvider, target cloudBatchTarget, grant string, swap func()) {
	t.Helper()
	const base = "/api/cloud-storage/baidu/schedule/"
	listed := baiduListedObservation(t, c, target)
	input := map[string]any{"sourceFolder": p.folder, "destination": target, "confirm": true,
		"reviewedGrant": baiduHTTPPairReview("happy:baidu:scheduled-import:v1\x00", grant)}
	wait := func() storageScheduleStatus {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for {
			var st storageScheduleStatus
			if r := c.call(t, base+"status", nil); r.status != 200 || json.Unmarshal(r.body, &st) != nil || time.Now().After(deadline) {
				t.Fatal("inbound status unavailable")
			}
			if !st.Active || st.Rounds > 0 {
				return st
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	stop := func(st storageScheduleStatus) {
		t.Helper()
		if st.Active {
			if r := c.call(t, base+"stop", map[string]string{"job": st.StopJob}); r.status != 200 {
				t.Fatal("inbound stop", r.status)
			}
		}
	}
	copied := func() bool {
		t.Helper()
		f := listBaiduOwnedPairFolder(t, c, "root", "")
		for _, item := range f.Items {
			if item.Name == p.inboundName && item.SHA256 == fmt.Sprintf("%x", sha256.Sum256([]byte(p.inbound))) {
				return true
			}
		}
		return false
	}
	before := p.operations.Load()
	swap()
	if baiduListedObservation(t, c, target) == listed {
		t.Fatal("same library")
	}
	reject := func() {
		t.Helper()
		r := c.call(t, base+"start", input)
		if r.status == 200 {
			st := wait()
			stop(st)
			t.Fatal("stale inbound choice accepted", r.status, "confirmed", st.TotalCopied, "matching file on replacement", copied())
		}
		if r.status != 409 || !strings.Contains(string(r.body), "baidu_import_review_changed") || p.operations.Load() != before || copied() {
			t.Fatal("stale listing reached inbound provider or library", r.status)
		}
	}
	reject()
	input["localObservation"] = listed
	reject()
	input["localObservation"] = "invalid"
	reject()
	swap()
	input["localObservation"] = listed
	// After an accepted Start, change the destination during the provider read.
	gate := &baiduCreateBarrier{stored: make(chan struct{}), release: make(chan struct{})}
	p.mu.Lock()
	p.firstList = gate
	p.mu.Unlock()
	start := func() {
		t.Helper()
		if r := c.call(t, base+"start", input); r.status != 200 {
			t.Fatal("original inbound start", r.status)
		}
	}
	start()
	select {
	case <-gate.stored:
		swap()
		close(gate.release)
	case <-time.After(5 * time.Second):
		t.Fatal("missing read")
	}
	st := wait()
	if st.Active || st.State != "check-local" || st.TotalCopied != 0 || st.Next != nil || copied() {
		t.Fatal("changed destination not stopped", st.State)
	}
	swap()
	if copied() {
		t.Fatal("unexpected write before explicit restart")
	}
	start()
	st = wait()
	stop(st)
	if st.TotalCopied != 1 || !copied() || p.writes() != ([3]int32{}) {
		t.Fatal("original inbound did not save exact bytes", st.State)
	}
	swap()
	if copied() {
		t.Fatal("replacement received original transfer")
	}
}
