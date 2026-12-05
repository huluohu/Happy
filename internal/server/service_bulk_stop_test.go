package server

import (
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/core"
	"io"
	"net"
	"testing"
	"time"
)

func TestBulkStopHandlerEnrolledPreviewRoute(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	w := request(s, "POST", "/api/services/bulk-stop/preview", `{"names":["missing"],"version":0}`, cookie)
	if w.Code != 403 {
		t.Fatalf("bulk preview route missing or wrong refusal: %d %s", w.Code, w.Body.String())
	}
}
func TestBulkStopHandlerStrictPreviewInput(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	for _, body := range []string{`{"names":["missing"],"version":null}`, `{"names":["missing"]}`, `{"names":["missing"],"version":0,"version":0}`, `{"Names":["missing"],"version":0}`, `{"names":["missing"],"Version":0}`} {
		w := request(s, "POST", "/api/services/bulk-stop/preview", body, cookie)
		if w.Code != 400 {
			t.Fatalf("ambiguous preview accepted: %s => %d", body, w.Code)
		}
	}
}

func TestBulkStopHandlerApprovalCancelAndReceipts(t *testing.T) {
	s := enrolledFixture(t)
	cookie := namedProfileLogin(t, s, "fixture-owner")
	up, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer up.Close()
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	addresses := map[string]string{}
	for _, name := range []string{"alpha", "beta"} {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		address := l.Addr().String()
		l.Close()
		addresses[name] = address
		raw, _ := json.Marshal(core.Spec{Name: name, Kind: "tcp", Listen: address, Target: up.Addr().String(), Enabled: true})
		w := request(s, "POST", "/api/preview", string(raw), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var plan core.Plan
		json.Unmarshal(w.Body.Bytes(), &plan)
		w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":%q,"confirm":true}`, plan.ID, "seed-"+name), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	preview := func() core.BulkStopReview {
		t.Helper()
		w := request(s, "POST", "/api/services/bulk-stop/preview", `{"names":["beta","alpha"],"version":2}`, cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var r core.BulkStopReview
		if e := json.Unmarshal(w.Body.Bytes(), &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	cancelled := preview()
	w := request(s, "POST", "/api/services/bulk-stop/cancel", fmt.Sprintf(`{"batchId":%q}`, cancelled.BatchID), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request(s, "POST", "/api/services/bulk-stop/execute", fmt.Sprintf(`{"batchId":%q,"digest":%q,"confirm":true}`, cancelled.BatchID, cancelled.Digest), cookie)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var status core.BulkStopStatus
	json.Unmarshal(w.Body.Bytes(), &status)
	if status.State != "cancelled" {
		t.Fatal("cancelled batch resumed")
	}
	review := preview()
	for _, item := range review.Items {
		w = request(s, "POST", "/api/execute", fmt.Sprintf(`{"planId":%q,"key":"guess-bulk-child","confirm":true}`, item.ChildPlanID), cookie)
		if w.Code == 200 {
			t.Fatal("public child approval bypass")
		}
	}
	body := fmt.Sprintf(`{"batchId":%q,"digest":%q,"confirm":true}`, review.BatchID, review.Digest)
	for i := 0; i < 2; i++ {
		w = request(s, "POST", "/api/services/bulk-stop/execute", body, cookie)
		if w.Code != 202 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		w = request(s, "POST", "/api/services/bulk-stop/status", fmt.Sprintf(`{"batchId":%q}`, review.BatchID), cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &status)
		if status.State != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if status.State != "completed" || status.ExpectedVersion != 4 {
		t.Fatal(status)
	}
	queries := []core.BulkStopReceiptQuery{}
	for _, item := range review.Items {
		queries = append(queries, core.BulkStopReceiptQuery{Name: item.Name, ChildPlanID: item.ChildPlanID})
	}
	raw, _ := json.Marshal(map[string]any{"items": queries})
	w = request(s, "POST", "/api/services/bulk-stop/receipts", string(raw), cookie)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var receipts struct{ Items []core.BulkStopReceipt }
	json.Unmarshal(w.Body.Bytes(), &receipts)
	if len(receipts.Items) != 2 {
		t.Fatal("missing receipts")
	}
	for _, r := range receipts.Items {
		if r.Observation != "receipt" || r.Job.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	for _, address := range addresses {
		if c, e := net.DialTimeout("tcp4", address, time.Second); e == nil {
			c.Close()
			t.Fatal("HTTP batch left socket open")
		}
	}
}
