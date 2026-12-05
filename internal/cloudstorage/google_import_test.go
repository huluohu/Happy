package cloudstorage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestGoogleImportReviewBindsSelectionOwnerVersionsAndDestination(t *testing.T) {
	c := &BrowserConnection{provider: "google", clock: time.Now}
	c.lease = &browserLease{
		owner: "owner", reader: &GooglePickerCatalog{}, expires: time.Now().Add(time.Minute),
		googleImportTicket: "selection-epoch", googleImportIDs: map[string]bool{"file": true},
	}
	selected := []Entry{{ID: "file", Name: "a.txt", Kind: KindBinary, Version: "9007199254740993", Bytes: 4}}
	old := []Entry{{ID: "prior", Name: "b.txt", Kind: KindBinary, Version: "7", Bytes: 4}}
	if _, e := c.GoogleImportSelection("owner", old); e == nil {
		t.Fatal("previously app-authorized item was not picked now")
	}
	digest := sha256.Sum256([]byte("approved file, version and destination"))
	wrong := sha256.Sum256([]byte("edited destination"))
	makeTicket := func() string {
		t.Helper()
		key, e := c.PrepareGoogleImportReview("owner", "selection-epoch", selected, digest)
		if e != nil {
			t.Fatal(e)
		}
		return key
	}
	key := makeTicket()
	if _, e := c.ConfirmGoogleImportReview("another-session", selected, digest, key); e == nil {
		t.Fatal("review stolen")
	}
	if _, e := c.ConfirmGoogleImportReview("owner", selected, wrong, key); e == nil {
		t.Fatal("edited preview accepted")
	}
	if _, e := c.ConfirmGoogleImportReview("owner", selected, digest, key); e == nil {
		t.Fatal("changed preview replay")
	}
	key = makeTicket()
	if scope, e := c.ConfirmGoogleImportReview("owner", selected, digest, key); e != nil || scope != "selection-epoch" {
		t.Fatal(scope, e)
	}
	if _, e := c.ConfirmGoogleImportReview("owner", selected, digest, key); e == nil {
		t.Fatal("success replayed")
	}
}

func TestGoogleImportRejectsEqualLengthReplacementDuringTransfer(t *testing.T) {
	const contents = "same length"
	changed := false
	var media int
	transport := baiduDirectoryFixtureTransport(func(req *http.Request) (*http.Response, error) {
		body := ""
		switch req.URL.Path {
		case "/drive/v3/files/folder":
			body = `{"id":"folder","name":"approved","mimeType":"application/vnd.google-apps.folder","version":"1","trashed":false}`
		case "/drive/v3/files/file":
			if req.URL.Query().Get("alt") == "media" {
				media++
				changed = true
				body = "other bytes"
			} else {
				v := "9007199254740993"
				if changed {
					v = "9007199254740994"
				}
				body = fmt.Sprintf(`{"id":"file","name":"text.txt","mimeType":"text/plain","parents":["folder"],"version":%q,"size":"11","trashed":false,"capabilities":{"canDownload":true}}`, v)
			}
		default:
			return nil, ErrProvider
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	r, e := newGooglePickerCatalog(googleDriveOrigin, "folder", "test-token", transport)
	if e != nil {
		t.Fatal(e)
	}
	wanted := Entry{ID: "file", Name: "text.txt", Kind: KindBinary, Version: "9007199254740993", Bytes: int64(len(contents))}
	data, e := r.downloadApproved(context.Background(), "file", &wanted)
	if e == nil || len(data.Data) != 0 || media != 1 {
		t.Fatal("post-read version recheck failed", e)
	}
}
