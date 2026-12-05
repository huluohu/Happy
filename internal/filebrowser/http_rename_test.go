package filebrowser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

// This entrypoint exercises the real Handler and Store through ServeHTTP only.
// Access, retained storage and payload deadline support are synthetic: no socket,
// enrolled account, native private root or browser qualification is implied.
func TestHTTPRenameBoundary(t *testing.T) {
	t.Run("lifecycle", testHTTPRenameLifecycle)
	t.Run("closed-control-boundary", testHTTPRenameClosedControlBoundary)
	t.Run("collision-and-stale", testHTTPRenameCollisionAndStale)
	t.Run("lost-response", testHTTPRenameLostResponse)
	t.Run("unknown-response", testHTTPRenameUnknownResponse)
	t.Run("authority", testHTTPRenameAuthority)
	t.Run("preview-budget", testHTTPRenamePreviewBudget)
	t.Run("mutation-admission", testHTTPRenameMutationAdmission)
}

func httpRenameBody(item fb.Item, version uint64, name string) string {
	return httpJSON(fb.Mutation{Operation: "rename", Version: version, FileID: item.ID, Revision: item.Revision, Name: name})
}

func httpRenameHeaders(t *testing.T, w *httptest.ResponseRecorder, media string) {
	t.Helper()
	for name, want := range map[string]string{
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Content-Type":            media,
		"Content-Length":          strconv.Itoa(w.Body.Len()),
	} {
		if got := w.Header().Get(name); got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}

func httpRenameError(t *testing.T, h http.Handler, r *http.Request, status int, code string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assertHTTPError(t, w, status, code)
	httpRenameHeaders(t, w, "application/json")
	if w.Body.String() != `{"code":"`+code+`"}` {
		t.Fatalf("error reflected request or internal data: %q", w.Body)
	}
}

func httpRenameDownload(t *testing.T, h http.Handler, d fb.DownloadRequest, status int) *httptest.ResponseRecorder {
	t.Helper()
	// Reuse the existing in-process deadline recorder. This provides the
	// handler's required capability, not evidence of actual socket deadlines.
	w := &httpDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httpRequest("POST", "/api/files/download", httpJSON(d)))
	if w.Code != status {
		t.Fatalf("download status %d body %q, want %d", w.Code, w.Body, status)
	}
	return w.ResponseRecorder
}

func httpRenamePersistedReceipt(t *testing.T, im fb.Image, planID string) fb.Receipt {
	t.Helper()
	// Observe the published synthetic evidence without reopening, repairing or
	// using a second validator. Production ValidateImage owns its acceptance.
	var disk struct {
		Receipts []struct {
			Receipt fb.Receipt `json:"receipt"`
		} `json:"receipts"`
		Intents []struct {
			Evidence struct {
				Receipt fb.Receipt `json:"receipt"`
			} `json:"evidence"`
		} `json:"intents"`
	}
	if err := json.Unmarshal(im.Raw, &disk); err != nil {
		t.Fatal(err)
	}
	for _, row := range disk.Receipts {
		if row.Receipt.PlanID == planID {
			return row.Receipt
		}
	}
	for _, row := range disk.Intents {
		if row.Evidence.Receipt.PlanID == planID {
			return row.Evidence.Receipt
		}
	}
	t.Fatal("original receipt is absent from published synthetic evidence")
	return fb.Receipt{}
}

// Catch a dropped rename branch, mutated blob identity/bytes, stale download
// admission, lost original receipts, or missing schema2/response safety headers.
func testHTTPRenameLifecycle(t *testing.T) {
	s, f, a := opened(t)
	payload := []byte("<svg onload='synthetic'>\x00\xff</svg>")
	published := publish(t, s, a, "Source.txt", payload, key(1))
	h := httpHandler(t, s)
	before, blobs := f.Snapshot()
	calls := len(f.Calls())
	var initial fb.Snapshot
	httpCall(t, h, "GET", "/api/files", "", 200, &initial)
	if initial.Schema != 2 || initial.Version != 1 || initial.Blocked || len(initial.Items) != 1 || initial.Items[0] != published.After {
		t.Fatalf("pre-rename HTTP snapshot contract: %+v", initial)
	}
	var plan fb.Plan
	w := httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(published.After, 1, "Renamed report.txt"), 200, &plan)
	httpRenameHeaders(t, w, "application/json")
	want := published.After
	want.Name, want.Revision = "Renamed report.txt", 2
	if plan.Operation != "rename" || plan.StoreID != testStoreID || plan.IdentityVersion != 1 || plan.Version != 1 || plan.Before == nil || *plan.Before != published.After || plan.After != want || plan.StageID != nil || plan.ID == "" || plan.Digest == "" {
		t.Fatalf("preview changed approved immutable metadata: %+v", plan)
	}
	previewImage, previewBlobs := f.Snapshot()
	if !reflect.DeepEqual(before, previewImage) || !reflect.DeepEqual(blobs, previewBlobs) || len(f.Calls()) != calls {
		t.Fatal("HTTP preview accessed or changed retained storage")
	}
	var receipt fb.Receipt
	w = httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)}), 200, &receipt)
	httpRenameHeaders(t, w, "application/json")
	renameExpectedReceipt(t, plan, receipt, "committed")
	originalResponse := append([]byte(nil), w.Body.Bytes()...)
	var snap fb.Snapshot
	w = httpCall(t, h, "GET", "/api/files", "", 200, &snap)
	httpRenameHeaders(t, w, "application/json")
	if snap.Schema != 2 || snap.Version != 2 || snap.Blocked || snap.Observation != "current" || len(snap.Items) != 1 || snap.Items[0] != want || len(snap.Stages) != 0 || len(snap.Receipts) != 2 {
		t.Fatalf("authoritative schema2 catalog: %+v", snap)
	}
	for _, original := range []fb.Receipt{published, receipt} {
		var retained fb.Receipt
		w = httpCall(t, h, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: original.PlanID}), 200, &retained)
		httpRenameHeaders(t, w, "application/json")
		if !reflect.DeepEqual(retained, original) || (original.PlanID == plan.ID && !bytes.Equal(w.Body.Bytes(), originalResponse)) {
			t.Fatal("HTTP readback changed original receipt evidence")
		}
	}
	final, finalBlobs := f.Snapshot()
	if !reflect.DeepEqual(blobs, finalBlobs) || len(blobs) != 1 {
		t.Fatal("rename changed original blob ID, count or bytes")
	}
	renameNoPayloadWrites(t, f.Calls()[calls:])
	if _, err := fb.ValidateImage(final.Raw, testStoreID); err != nil {
		t.Fatalf("published rename evidence is invalid: %v", err)
	}
	if !reflect.DeepEqual(httpRenamePersistedReceipt(t, final, plan.ID), receipt) {
		t.Fatal("wire receipt differs from original retained evidence")
	}
	hash := sha256.Sum256(payload)
	if want.ID != published.FileID || want.Bytes != int64(len(payload)) || want.SHA256 != hex.EncodeToString(hash[:]) || want.Trashed {
		t.Fatal("rename changed stable file identity or original content metadata")
	}
	download := fb.DownloadRequest{FileID: want.ID, Revision: 2, SHA256: want.SHA256}
	w = httpRenameDownload(t, h, download, 200)
	httpRenameHeaders(t, w, "application/octet-stream")
	if !bytes.Equal(w.Body.Bytes(), payload) || w.Header().Get("Content-Disposition") != `attachment; filename="download.bin"; filename*=UTF-8''Renamed%20report.txt` {
		t.Fatalf("renamed download changed bytes or attachment name: %q %v", w.Body, w.Header())
	}
	download.Revision = 1
	w = httpRenameDownload(t, h, download, 409)
	assertHTTPError(t, w, 409, "files_conflict")
	httpRenameHeaders(t, w, "application/json")
	if f.OpenReaders() != 0 {
		t.Fatal("download leaked a synthetic blob reader")
	}
}

// Catch relaxed routing/headers, mixed or aliased JSON branches, missing exact
// fields, unsafe names/numbers, or a control reader exceeding its 4096-byte cap.
func testHTTPRenameClosedControlBoundary(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	h := httpHandler(t, s)
	valid := httpRenameBody(source.After, 1, "target.txt")
	before, blobs := f.Snapshot()
	calls := len(f.Calls())
	for _, field := range []string{"operation", "version", "fileId", "revision", "name"} {
		for _, change := range []string{"missing", "null", "alias"} {
			t.Run(change+"/"+field, func(t *testing.T) {
				var object map[string]json.RawMessage
				if err := json.Unmarshal([]byte(valid), &object); err != nil {
					t.Fatal(err)
				}
				value := object[field]
				delete(object, field)
				if change == "null" {
					object[field] = json.RawMessage("null")
				} else if change == "alias" {
					object[strings.ToUpper(field)] = value
				}
				httpRenameError(t, h, httpRequest("POST", "/api/files/preview", httpJSON(object)), 400, "files_invalid")
			})
		}
	}
	for _, tc := range []struct{ name, body string }{
		{"unknown-field", strings.TrimSuffix(valid, "}") + `,"ownerId":"other"}`},
		{"mixed-stage", strings.TrimSuffix(valid, "}") + `,"stageId":"s-11111111111111111111111111111111"}`},
		{"duplicate", strings.TrimSuffix(valid, "}") + `,"name":"other"}`},
		{"escaped-duplicate", strings.TrimSuffix(valid, "}") + `,"\u006eame":"other"}`},
		{"trailing-json", valid + " {}"},
		{"fractional-version", strings.Replace(valid, `"version":1`, `"version":1.0`, 1)},
		{"unsafe-version", strings.Replace(valid, `"version":1`, `"version":9007199254740992`, 1)},
		{"exponent-revision", strings.Replace(valid, `"revision":1`, `"revision":1e0`, 1)},
		{"zero-revision", strings.Replace(valid, `"revision":1`, `"revision":0`, 1)},
		{"unsafe-revision", strings.Replace(valid, `"revision":1`, `"revision":9007199254740992`, 1)},
		{"name-number", strings.Replace(valid, `"target.txt"`, "3", 1)},
		{"name-surrogate", strings.Replace(valid, `"target.txt"`, `"\ud800"`, 1)},
		{"name-utf8", strings.Replace(valid, "target.txt", "\xff", 1)},
		{"empty-object", "{}"},
		{"array", "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpRenameError(t, h, httpRequest("POST", "/api/files/preview", tc.body), 400, "files_invalid")
		})
	}
	for _, name := range []string{"", "../target", `x\y`, "NUL.txt", " leading", "trailing ", "dot.", "e\u0301.txt", "x\x00y", strings.Repeat("a", 121)} {
		t.Run("name/"+name, func(t *testing.T) {
			// A map retains name even when it is empty; omitempty must not hide
			// the empty-name branch from the closed wire grammar.
			body := httpJSON(map[string]any{"operation": "rename", "version": 1, "fileId": source.FileID, "revision": 1, "name": name})
			httpRenameError(t, h, httpRequest("POST", "/api/files/preview", body), 400, "files_invalid")
		})
	}
	for _, tc := range []struct {
		name, method, path string
		modify             func(*http.Request)
		status             int
		code               string
	}{
		{"new-route", "POST", "/api/files/rename", nil, 404, "files_not_found"},
		{"trailing-slash", "POST", "/api/files/preview/", nil, 404, "files_not_found"},
		{"query", "POST", "/api/files/preview?x=1", nil, 400, "files_invalid"},
		{"empty-query", "POST", "/api/files/preview?", nil, 400, "files_invalid"},
		{"escaped-route", "POST", "/api/files/%70review", nil, 400, "files_invalid"},
		{"method", "GET", "/api/files/preview", nil, 405, "files_method"},
		{"host", "POST", "/api/files/preview", func(r *http.Request) { r.Host = "evil.invalid" }, 403, "files_forbidden"},
		{"missing-origin", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Del("Origin") }, 403, "files_forbidden"},
		{"wrong-origin", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Origin", "http://evil.invalid") }, 403, "files_forbidden"},
		{"duplicate-origin", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Add("Origin", httpOrigin) }, 403, "files_forbidden"},
		{"cross-site", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403, "files_forbidden"},
		{"media", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415, "files_media"},
		{"encoding", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 415, "files_media"},
		{"range", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Range", "bytes=0-1") }, 416, "files_range"},
		{"trailer", "POST", "/api/files/preview", func(r *http.Request) { r.Header.Set("Trailer", "X-Test") }, 400, "files_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httpRequest(tc.method, tc.path, valid)
			if tc.modify != nil {
				tc.modify(r)
			}
			httpRenameError(t, h, r, tc.status, tc.code)
		})
	}
	for _, path := range []string{"/api/files/execute", "/api/files/receipt", "/api/files/cancel"} {
		t.Run("wrong-operation"+path, func(t *testing.T) {
			httpRenameError(t, h, httpRequest("POST", path, valid), 400, "files_invalid")
		})
	}
	for _, length := range []int64{4097, -1} {
		t.Run("oversize/"+strconv.FormatInt(length, 10), func(t *testing.T) {
			body := valid + strings.Repeat(" ", 4097-len(valid))
			r := httpRequest("POST", "/api/files/preview", body)
			r.ContentLength = length
			httpRenameError(t, h, r, 413, "files_size")
		})
	}
	after, afterBlobs := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, afterBlobs) || len(f.Calls()) != calls {
		t.Fatal("refused HTTP rename changed or accessed retained storage")
	}
	for _, length := range []int64{4096, -1} {
		t.Run("exact-limit/"+strconv.FormatInt(length, 10), func(t *testing.T) {
			body := valid + strings.Repeat(" ", 4096-len(valid))
			r := httpRequest("POST", "/api/files/preview", body)
			r.ContentLength = length
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var plan fb.Plan
			if w.Code != 200 || fb.DecodeExact(w.Body.Bytes(), &plan) != nil || plan.Operation != "rename" || plan.After.Name != "target.txt" {
				t.Fatalf("4096-byte rename was not accepted: %d %q", w.Code, w.Body)
			}
			httpRenameHeaders(t, w, "application/json")
		})
	}
}

// Catch a wire-level collision becoming a generic failure, or stale/competing
// previews overwriting the current catalog instead of retaining not_applied.
func testHTTPRenameCollisionAndStale(t *testing.T) {
	t.Run("preview-conflicts-and-stale-execute", func(t *testing.T) {
		s, f, a := opened(t)
		source := publish(t, s, a, "source", []byte("one"), key(1))
		other := publish(t, s, a, "Straße.txt", []byte("two"), key(2))
		h := httpHandler(t, s)
		before, blobs := f.Snapshot()
		for _, tc := range []struct {
			name, body, code string
		}{
			{"folded-collision", httpRenameBody(source.After, 2, "STRASSE.txt"), "files_name_conflict"},
			{"stale-version", httpRenameBody(source.After, 1, "new"), "files_conflict"},
			{"same-name", httpRenameBody(source.After, 2, "source"), "files_conflict"},
			{"stale-revision", httpJSON(fb.Mutation{Operation: "rename", Version: 2, FileID: source.FileID, Revision: 2, Name: "new"}), "files_conflict"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				httpRenameError(t, h, httpRequest("POST", "/api/files/preview", tc.body), 409, tc.code)
			})
		}
		after, afterBlobs := f.Snapshot()
		if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, afterBlobs) {
			t.Fatal("refused preview changed retained evidence")
		}
		var rename, trash fb.Plan
		httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 2, "new"), 200, &rename)
		httpCall(t, h, "POST", "/api/files/preview", httpJSON(fb.Mutation{Operation: "trash", Version: 2, FileID: other.FileID, Revision: 1}), 200, &trash)
		httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: trash.ID, Key: key(3)}), 200, &fb.Receipt{})
		var receipt fb.Receipt
		httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: rename.ID, Key: key(4)}), 200, &receipt)
		renameExpectedReceipt(t, rename, receipt, "not_applied")
		var retained fb.Receipt
		httpCall(t, h, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: rename.ID}), 200, &retained)
		if !reflect.DeepEqual(retained, receipt) {
			t.Fatal("stale rename lost original not_applied receipt")
		}
		var snap fb.Snapshot
		httpCall(t, h, "GET", "/api/files", "", 200, &snap)
		if snap.Schema != 2 || snap.Version != 3 || snap.Blocked || len(snap.Items) != 2 {
			t.Fatalf("stale rename catalog: %+v", snap)
		}
		wantOther := other.After
		wantOther.Revision, wantOther.Trashed = 2, true
		foundSource, foundOther := false, false
		for _, item := range snap.Items {
			if item.ID == source.FileID {
				foundSource = item == source.After
			}
			if item.ID == other.FileID {
				foundOther = item == wantOther
			}
		}
		_, finalBlobs := f.Snapshot()
		if !foundSource || !foundOther || !reflect.DeepEqual(blobs, finalBlobs) {
			t.Fatal("stale HTTP rename overwrote source, competing catalog change or payload")
		}
	})
	t.Run("reservation-race", func(t *testing.T) {
		s, f, a := opened(t)
		source := publish(t, s, a, "source", []byte("one"), key(1))
		h := httpHandler(t, s)
		var plan fb.Plan
		httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "Straße.txt"), 200, &plan)
		var stage fb.Stage
		httpCall(t, h, "POST", "/api/files/stages", `{"name":"STRASSE.txt","bytes":0}`, 201, &stage)
		before, blobs := f.Snapshot()
		var receipt fb.Receipt
		httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)}), 200, &receipt)
		renameExpectedReceipt(t, plan, receipt, "not_applied")
		var snap fb.Snapshot
		httpCall(t, h, "GET", "/api/files", "", 200, &snap)
		if snap.Schema != 2 || snap.Version != 1 || snap.Blocked || len(snap.Items) != 1 || snap.Items[0] != source.After || len(snap.Stages) != 1 || !reflect.DeepEqual(snap.Stages[0], stage) {
			t.Fatalf("name reservation race changed source or reservation: %+v", snap)
		}
		after, finalBlobs := f.Snapshot()
		if reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, finalBlobs) || !reflect.DeepEqual(httpRenamePersistedReceipt(t, after, plan.ID), receipt) {
			t.Fatal("name race did not retain exactly its original outcome with original bytes")
		}
		httpRenameError(t, h, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(3)})), 409, "files_conflict")
	})
}

type httpRenameLostWriter struct {
	*httptest.ResponseRecorder
	wrote bool
}

func (w *httpRenameLostWriter) Write([]byte) (int, error) {
	w.wrote = true
	return 0, io.ErrClosedPipe
}

func httpRenameFreshHandler(t *testing.T, s *fb.Store, session string) http.Handler {
	t.Helper()
	h, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
		return access("owner", "epoch", session), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Catch response loss being treated as rollback or recovery replaying execute.
// The only recovery calls are receipt/List reads from a new synthetic session.
func testHTTPRenameLostResponse(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "source", []byte("original\x00\xff"), key(1))
	h := httpHandler(t, s)
	var plan fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "renamed"), 200, &plan)
	w := &httpRenameLostWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})))
	if !w.wrote || w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("test did not discard the execute response after commit")
	}
	committed, blobs := f.Snapshot()
	original := httpRenamePersistedReceipt(t, committed, plan.ID)
	renameExpectedReceipt(t, plan, original, "committed")
	calls := len(f.Calls())
	fresh := httpRenameFreshHandler(t, s, "reauthenticated-session")
	var recovered fb.Receipt
	response := httpCall(t, fresh, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID}), 200, &recovered)
	httpRenameHeaders(t, response, "application/json")
	if !reflect.DeepEqual(recovered, original) || response.Body.String() != httpJSON(original) {
		t.Fatal("lost response recovery changed the original persisted receipt")
	}
	var again fb.Receipt
	second := httpCall(t, fresh, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID}), 200, &again)
	if !reflect.DeepEqual(again, original) || !bytes.Equal(response.Body.Bytes(), second.Body.Bytes()) {
		t.Fatal("readback regenerated receipt identity or time")
	}
	var snap fb.Snapshot
	httpCall(t, fresh, "GET", "/api/files", "", 200, &snap)
	if snap.Version != 2 || snap.Schema != 2 || snap.Blocked || len(snap.Items) != 1 || snap.Items[0] != plan.After || len(snap.Receipts) != 2 {
		t.Fatalf("lost response did not commit one rename: %+v", snap)
	}
	after, afterBlobs := f.Snapshot()
	if !reflect.DeepEqual(committed, after) || !reflect.DeepEqual(blobs, afterBlobs) || len(f.Calls()) != calls {
		t.Fatal("receipt-only recovery performed storage I/O or replayed rename")
	}
}

// Catch an admitted storage failure becoming a false terminal outcome, exposing
// internal details, or allowing new writes instead of original unknown readback.
func testHTTPRenameUnknownResponse(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	h := httpHandler(t, s)
	var plan fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "renamed"), 200, &plan)
	f.FailOnce(ft.PointAfterRename, errors.New("synthetic internal/path must not escape"))
	httpRenameError(t, h, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})), 503, "files_storage_uncertain")
	visible, blobs := f.Snapshot()
	original := httpRenamePersistedReceipt(t, visible, plan.ID)
	renameExpectedReceipt(t, plan, original, "unknown")
	calls := len(f.Calls())
	fresh := httpRenameFreshHandler(t, s, "receipt-session")
	for range 2 {
		var receipt fb.Receipt
		w := httpCall(t, fresh, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID}), 200, &receipt)
		httpRenameHeaders(t, w, "application/json")
		if !reflect.DeepEqual(receipt, original) || receipt.ResultVersion != nil {
			t.Fatal("unknown response invented a terminal result or new evidence")
		}
	}
	var snap fb.Snapshot
	httpCall(t, fresh, "GET", "/api/files", "", 200, &snap)
	if snap.Schema != 2 || !snap.Blocked || snap.Observation != "last_verified" || snap.Version != 1 || len(snap.Items) != 1 || snap.Items[0] != source.After {
		t.Fatalf("uncertain HTTP response lost last-verified fence: %+v", snap)
	}
	httpRenameError(t, fresh, httpRequest("POST", "/api/files/preview", httpRenameBody(source.After, 1, "new-attempt")), 503, "files_storage_uncertain")
	httpRenameError(t, fresh, httpRequest("POST", "/api/files/stages", `{"name":"blocked","bytes":0}`), 503, "files_storage_uncertain")
	after, afterBlobs := f.Snapshot()
	if !reflect.DeepEqual(visible, after) || !reflect.DeepEqual(blobs, afterBlobs) || len(f.Calls()) != calls {
		t.Fatal("unknown receipt recovery/fence replayed or changed retained evidence")
	}
}

// Catch missing/revoked/changed grants obtaining a preview, execute, receipt,
// catalog or payload. These are synthetic Access claims, not real RBAC evidence.
func testHTTPRenameAuthority(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "private-source", []byte("private-original"), key(1))
	h := httpHandler(t, s)
	var plan fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "private-renamed"), 200, &plan)
	before, blobs := f.Snapshot()
	calls := len(f.Calls())
	for _, tc := range []struct {
		name     string
		provider fb.AccessProvider
	}{
		{"missing", func(*http.Request) (fb.Access, error) { return nil, nil }},
		{"provider-error", func(*http.Request) (fb.Access, error) { return nil, errors.New("private credential/path") }},
		{"revoked", func(*http.Request) (fb.Access, error) {
			a := access("owner", "epoch", "session")
			a.Revoke()
			return a, nil
		}},
		{"identity-invalidated", func(*http.Request) (fb.Access, error) {
			a := access("owner", "epoch", "session")
			a.ChangeIdentityVersion(2)
			return a, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denied, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, tc.provider)
			if err != nil {
				t.Fatal(err)
			}
			for _, request := range []*http.Request{
				httpRequest("GET", "/api/files", ""),
				httpRequest("POST", "/api/files/preview", httpRenameBody(source.After, 1, "unauthorized")),
				httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})),
				httpRequest("POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: source.PlanID})),
				httpRequest("POST", "/api/files/download", httpJSON(fb.DownloadRequest{FileID: source.FileID, Revision: 1, SHA256: source.After.SHA256})),
			} {
				httpRenameError(t, denied, request, 403, "files_forbidden")
			}
		})
	}
	for _, change := range []string{"revoke-during-body", "invalidate-during-body"} {
		t.Run(change, func(t *testing.T) {
			grant := access("owner", "epoch", "session")
			changing, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
				return grant, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			body := httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})
			r := httpRequest("POST", "/api/files/execute", body)
			reader := strings.NewReader(body)
			r.Body = io.NopCloser(httpReadFunc(func(p []byte) (int, error) {
				if change == "revoke-during-body" {
					grant.Revoke()
				} else {
					grant.ChangeIdentityVersion(2)
				}
				return reader.Read(p)
			}))
			httpRenameError(t, changing, r, 403, "files_forbidden")
		})
	}
	for _, tc := range []struct{ name, owner, epoch string }{{"other-owner", "other", "epoch"}, {"changed-epoch", "owner", "new-epoch"}} {
		t.Run(tc.name, func(t *testing.T) {
			isolated, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
				return access(tc.owner, tc.epoch, "session"), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			var snap fb.Snapshot
			httpCall(t, isolated, "GET", "/api/files", "", 200, &snap)
			if len(snap.Items)+len(snap.Stages)+len(snap.Receipts) != 0 {
				t.Fatal("owner or epoch received private catalog data")
			}
			httpRenameError(t, isolated, httpRequest("POST", "/api/files/preview", httpRenameBody(source.After, 1, "unauthorized")), 404, "files_not_found")
			httpRenameError(t, isolated, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})), 404, "files_not_found")
			httpRenameError(t, isolated, httpRequest("POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: source.PlanID})), 404, "files_not_found")
			w := httpRenameDownload(t, isolated, fb.DownloadRequest{FileID: source.FileID, Revision: 1, SHA256: source.After.SHA256}, 404)
			assertHTTPError(t, w, 404, "files_not_found")
		})
	}
	fresh := httpRenameFreshHandler(t, s, "new-session")
	httpRenameError(t, fresh, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})), 404, "files_not_found")
	httpRenameError(t, fresh, httpRequest("POST", "/api/files/cancel", httpJSON(fb.PlanRequest{PlanID: plan.ID})), 404, "files_not_found")
	versioned, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
		return ft.NewAccess(ft.Claims{OwnerID: identityID("owner"), Epoch: identityID("epoch"), SessionBinding: "session", IdentityVersion: 2, ExpiresAt: time.Now().Add(time.Hour)}, nil), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	httpRenameError(t, versioned, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)})), 404, "files_not_found")
	after, afterBlobs := f.Snapshot()
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(blobs, afterBlobs) || len(f.Calls()) != calls {
		t.Fatal("refused authority changed retained data or consumed owner plan/key")
	}
	var committed, retained fb.Receipt
	httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plan.ID, Key: key(2)}), 200, &committed)
	renameExpectedReceipt(t, plan, committed, "committed")
	httpCall(t, fresh, "POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID}), 200, &retained)
	if !reflect.DeepEqual(committed, retained) {
		t.Fatal("same owner/epoch could not recover original receipt after reauthentication")
	}
	for _, tc := range []struct{ owner, epoch string }{{"other", "epoch"}, {"owner", "new-epoch"}} {
		isolated, err := fb.NewHandler(func() (*fb.Store, error) { return s, nil }, httpOrigin, func(*http.Request) (fb.Access, error) {
			return access(tc.owner, tc.epoch, "receipt-session"), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		httpRenameError(t, isolated, httpRequest("POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: plan.ID})), 404, "files_not_found")
	}
}

// Catch lost shared preview admission: four reviews fit, the fifth is a bounded
// 429, and consuming a cancelled review frees its slot without renaming content.
func testHTTPRenamePreviewBudget(t *testing.T) {
	s, _, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	h := httpHandler(t, s)
	plans := make([]fb.Plan, 4)
	for i := range plans {
		httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "target"+strconv.Itoa(i)), 200, &plans[i])
	}
	httpRenameError(t, h, httpRequest("POST", "/api/files/preview", httpRenameBody(source.After, 1, "fifth")), 429, "files_busy")
	httpCall(t, h, "POST", "/api/files/cancel", httpJSON(fb.PlanRequest{PlanID: plans[0].ID}), 200, &fb.CancelResult{})
	var receipt fb.Receipt
	httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: plans[0].ID, Key: key(2)}), 200, &receipt)
	renameExpectedReceipt(t, plans[0], receipt, "not_applied")
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "fifth"), 200, &fb.Plan{})
	var snap fb.Snapshot
	httpCall(t, h, "GET", "/api/files", "", 200, &snap)
	if snap.Version != 1 || snap.Blocked || len(snap.Items) != 1 || snap.Items[0] != source.After {
		t.Fatal("preview contention or cancelled review renamed source")
	}
}

// Catch a second HTTP mutation bypassing the writer token, losing its bounded
// busy response, or consuming a waiting plan/key before it can be admitted.
func testHTTPRenameMutationAdmission(t *testing.T) {
	s, f, a := opened(t)
	source := publish(t, s, a, "source", []byte("original"), key(1))
	h := httpHandler(t, s)
	var first, second fb.Plan
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "first"), 200, &first)
	httpCall(t, h, "POST", "/api/files/preview", httpRenameBody(source.After, 1, "second"), 200, &second)
	bar := f.Pause(ft.PointIndexWrite)
	defer bar.Release()
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(w, httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: first.ID, Key: key(2)})))
	}()
	reached(t, bar.Reached)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r := httpRequest("POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: second.ID, Key: key(3)})).WithContext(ctx)
	httpRenameError(t, h, r, 429, "files_busy")
	httpRenameError(t, h, httpRequest("POST", "/api/files/receipt", httpJSON(fb.PlanRequest{PlanID: second.ID})), 404, "files_not_found")
	bar.Release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("first HTTP mutation failed to complete after release")
	}
	var receipt fb.Receipt
	if w.Code != 200 || fb.DecodeExact(w.Body.Bytes(), &receipt) != nil {
		t.Fatalf("admitted mutation response: %d %q", w.Code, w.Body)
	}
	renameExpectedReceipt(t, first, receipt, "committed")
	httpCall(t, h, "POST", "/api/files/execute", httpJSON(fb.ExecuteRequest{PlanID: second.ID, Key: key(3)}), 200, &receipt)
	renameExpectedReceipt(t, second, receipt, "not_applied")
	var snap fb.Snapshot
	httpCall(t, h, "GET", "/api/files", "", 200, &snap)
	if snap.Version != 2 || snap.Blocked || len(snap.Items) != 1 || snap.Items[0] != first.After {
		t.Fatal("waiting mutation altered the already committed rename")
	}
}
