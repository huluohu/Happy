package cloudstorage

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGooglePickerFencesTheFirstFolderAndVerifiesChosenMembers(t *testing.T) {
	now := time.Now()
	var requests atomic.Int32
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer owned-picker-token" {
			http.Error(w, "", 403)
			return
		}
		var parent, mime string
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if id == "AllowedFolder" {
			fmt.Fprint(w, `{"id":"AllowedFolder","name":"已选目录","mimeType":"application/vnd.google-apps.folder","version":"1","trashed":false}`)
			return
		}
		if id == "Inside" {
			parent = "AllowedFolder"
			mime = "text/plain"
		} else {
			parent = "Neighbor"
			mime = "text/plain"
		}
		fmt.Fprintf(w, `{"id":%q,"name":"document.txt","mimeType":%q,"parents":[%q],"version":"2","size":"5","trashed":false}`, id, mime, parent)
	}))
	defer peer.Close()
	c := &BrowserConnection{provider: "google", clock: func() time.Time { return now }, picker: &googlePickerConfig{appID: "1234567890", key: "owned-public-picker-key", makeReader: func(folder, token string) (*GooglePickerCatalog, error) {
		return newGooglePickerCatalog(peer.URL, folder, token, peer.Client().Transport)
	}}}
	c.open = func(owner string, when time.Time) (string, *regionalConsent, error) {
		state, _, h, e := newRegionalConsent("google", owner, when, true)
		return state, h, e
	}
	c.exchange = func(_ context.Context, h *regionalConsent, owner, state, code string, at time.Time) (ephemeralGoogleGrant, error) {
		_, ok := h.consume("google", owner, state, at)
		if !ok {
			return ephemeralGoogleGrant{}, ErrInvalid
		}
		return ephemeralGoogleGrant{token: "owned-picker-token", expires: at.Add(time.Hour)}, nil
	}
	ctx := context.Background()
	start, e := c.Begin("owner")
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Complete(ctx, "owner", start.URL, "code"); e != nil {
		t.Fatal(e)
	}
	if s := c.Status("owner"); !s.Authorized || s.Connected || !s.Picker {
		t.Fatal("missing staged Picker state", s)
	}
	if _, e = c.List(ctx, "owner"); e == nil || requests.Load() != 0 {
		t.Fatal("reader existed before folder selection")
	}
	if _, e = c.PickerTicket("not-owner", "folder"); e == nil {
		t.Fatal("wrong session saw token")
	}
	ticket, e := c.PickerTicket("owner", "folder")
	if e != nil || ticket.Token != "owned-picker-token" || ticket.AppID != "1234567890" {
		t.Fatal("no Picker credential", e)
	}
	if strings.Contains(fmt.Sprintf("%+v", ticket), ticket.Token) {
		t.Fatal("token rendered in formatting")
	}
	if e = c.PickerApply(ctx, "not-owner", ticket.Ticket, []string{"AllowedFolder"}); e == nil || requests.Load() != 0 {
		t.Fatal("wrong session used ticket")
	}
	if e = c.PickerApply(ctx, "owner", ticket.Ticket, []string{"AllowedFolder"}); e != nil {
		t.Fatal(e)
	}
	if e = c.PickerApply(ctx, "owner", ticket.Ticket, []string{"AllowedFolder"}); e == nil {
		t.Fatal("ticket replay")
	}
	if s := c.Status("owner"); !s.Connected || s.Folder != "AllowedFolder" {
		t.Fatal("did not bind folder", s)
	}
	if _, e = c.PickerTicket("owner", "folder"); e == nil {
		t.Fatal("mutated an active folder")
	}
	member, e := c.PickerTicket("owner", "files")
	if e != nil || member.Folder != "AllowedFolder" {
		t.Fatal("bad member intent", e)
	}
	if e = c.PickerApply(ctx, "owner", member.Ticket, []string{"Inside", "Outside"}); e == nil {
		t.Fatal("accepted neighbor folder")
	}
	member, e = c.PickerTicket("owner", "files")
	if e != nil {
		t.Fatal(e)
	}
	if e = c.PickerApply(ctx, "owner", member.Ticket, []string{"Inside"}); e != nil {
		t.Fatal(e)
	}
	c.Disconnect("owner")
	n := requests.Load()
	if _, e = c.PickerTicket("owner", "files"); e == nil || requests.Load() != n {
		t.Fatal("continued after disconnect")
	}
}
