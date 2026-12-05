package core

import (
	"bytes"
	"context"
	"fmt"
	"happy.local/happy/internal/dlnaservice"
	"happy.local/happy/internal/filebrowser"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func dlnaOwnedFixture(t *testing.T, g *Gateway, p Principal, s *filebrowser.Store) DLNASelection {
	t.Helper()
	a := fileGrant(t, g, p)
	data := []byte("owned DLNA range media 0123456789")
	stage, e := s.Reserve(a, "owned.wav", int64(len(data)))
	if e != nil {
		t.Fatal(e)
	}
	_, e = s.Upload(context.Background(), a, stage.ID, bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	catalog, e := s.List(a)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := s.Preview(a, filebrowser.Mutation{Operation: "publish", Version: catalog.Version, StageID: stage.ID})
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := s.Execute(a, plan.ID, "k-"+strings.Repeat("b", 32))
	if e != nil {
		t.Fatal(e)
	}
	return DLNASelection{FileID: receipt.After.ID, Revision: receipt.After.Revision, SHA256: receipt.After.SHA256, Title: "Owned media", MIME: "audio/wav"}
}
func dlnaDraft(t *testing.T, selection DLNASelection) DLNADraft {
	return DLNADraft{Name: "owned-media", Selections: []DLNASelection{selection}, Config: dlnaservice.Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "Owned DLNA", HTTPListen: freeAddress(t)}}
}
func dlnaWait(t *testing.T, g *Gateway, p Principal, name, want string) DLNAStatus {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		status, e := g.DLNAStatus(p)
		if e != nil {
			t.Fatal(e)
		}
		for _, s := range status.Services {
			if s.Name == name && s.Runtime == want {
				return status
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	status, _ := g.DLNAStatus(p)
	t.Fatalf("DLNA state did not reach %s: %+v", want, status)
	return status
}
func TestDLNAOwnedGatewayPreviewExecuteBrowseRangeStopAndRestartLock(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	selection := dlnaOwnedFixture(t, g, p, s)
	draft := dlnaDraft(t, selection)
	review, e := g.PreviewDLNA(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = net.DialTimeout("tcp4", draft.Config.HTTPListen, 20*time.Millisecond); e == nil {
		t.Fatal("preview exposed listener")
	}
	if _, e = g.ExecuteDLNA(p, review.ID, strings.Repeat("0", 64), "dlna-start-one"); e == nil {
		t.Fatal("wrong approval digest accepted")
	}
	job, e := g.ExecuteDLNA(p, review.ID, review.Digest, "dlna-start-one")
	if e != nil || job.Status != "running" {
		t.Fatal(job, e)
	}
	status := dlnaWait(t, g, p, draft.Name, "listening")
	if status.Version != 1 {
		t.Fatal(status.Version)
	}
	url := "http://" + draft.Config.HTTPListen
	req, _ := http.NewRequest("GET", url+"/media/"+selection.FileID, nil)
	req.Header.Set("Range", "bytes=0-4")
	resp, e := http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 206 || string(body) != "owned" {
		t.Fatalf("range %d %q", resp.StatusCode, body)
	}
	urn := "urn:schemas-upnp-org:service:ContentDirectory:1"
	soap := `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Browse xmlns:u="` + urn + `"><ObjectID>0</ObjectID><BrowseFlag>BrowseDirectChildren</BrowseFlag><Filter>*</Filter><StartingIndex>0</StartingIndex><RequestedCount>0</RequestedCount><SortCriteria></SortCriteria></u:Browse></s:Body></s:Envelope>`
	req, _ = http.NewRequest("POST", url+"/upnp/control/content", strings.NewReader(soap))
	req.Header.Set("Content-Type", "text/xml")
	req.Header.Set("SOAPAction", `"`+urn+`#Browse"`)
	resp, e = http.DefaultClient.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "<TotalMatches>1</TotalMatches>") || !strings.Contains(string(body), selection.FileID) {
		t.Fatalf("browse %d %s", resp.StatusCode, body)
	}
	stop, e := g.PreviewDLNAStop(p, draft.Name, status.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDLNA(p, stop.ID, stop.Digest, "dlna-stop-one"); e != nil {
		t.Fatal(e)
	}
	dlnaWait(t, g, p, draft.Name, "stopped")
	l, e := net.Listen("tcp4", draft.Config.HTTPListen)
	if e != nil {
		t.Fatal("stop socket leaked", e)
	}
	l.Close()
	draft.Version = 2
	draft.Config.GroupByMediaType = true
	review, e = g.PreviewDLNA(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDLNA(p, review.ID, review.Digest, "dlna-start-two"); e != nil {
		t.Fatal(e)
	}
	dlnaWait(t, g, p, draft.Name, "listening")
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "dlna-reopen-session")
	if e != nil {
		t.Fatal(e)
	}
	recovered := dlnaWait(t, reopened, fresh, draft.Name, "restart_locked")
	if len(recovered.Services) != 1 || !recovered.Services[0].Config.GroupByMediaType ||
		recovered.Services[0].Config.ApprovedDigest != review.Config.ApprovedDigest {
		t.Fatal("restart changed the approved media catalog layout or manifest")
	}
	detached, e := reopened.DLNAReadReceipt(fresh, review.ID, review.Digest)
	if e != nil || detached.Status != "succeeded" || detached.Operation != dlnaStartOperation || detached.Key != "" {
		t.Fatal("actual persisted receipt cannot be read across session without key", detached, e)
	}
	if _, e = reopened.ExecuteDLNA(fresh, review.ID, review.Digest, "detached-replay-must-fail"); e == nil {
		t.Fatal("read evidence replayed after restart")
	}

	l, e = net.Listen("tcp4", draft.Config.HTTPListen)
	if e != nil {
		t.Fatal("restart silently exposed media", e)
	}
	l.Close()
	raw, e := os.ReadFile(path)
	if e != nil || !strings.Contains(string(raw), `"schema":24`) || strings.Contains(string(raw), "owned DLNA range media") {
		t.Fatalf("private schema/media bytes %v", e)
	}
	if _, e = localDecodeState(raw); e != nil {
		t.Fatal("schema24 full private reader", e)
	}
	_ = fmt.Sprint(status)
}
func TestDLNAOwnedGatewayACLAndVersionReadCannotBeBypassed(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	selection := dlnaOwnedFixture(t, g, p, s)
	draft := dlnaDraft(t, selection)
	viewer := p
	viewer.Role = "viewer"
	if _, e := g.PreviewDLNA(context.Background(), viewer, draft); e == nil {
		t.Fatal("viewer sharing accepted")
	}
	draft.Selections[0].SHA256 = strings.Repeat("0", 64)
	if _, e := g.PreviewDLNA(context.Background(), p, draft); e == nil {
		t.Fatal("unowned or altered resource accepted")
	}
	if _, e := g.PreviewDLNA(context.Background(), owner, draft); e == nil {
		t.Fatal("bootstrap owner sharing accepted")
	}
}
