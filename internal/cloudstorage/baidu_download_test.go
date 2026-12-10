package cloudstorage

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestBaiduDownloadAllowsOnlyScopedMetadataAndCredentialedFirstHop(t *testing.T) {
	const token = "owned-api-token"
	const blob = "actual file bytes"
	var mode atomic.Int32
	var contentCalls, refusedCalls, metadataCalls atomic.Int32
	refused := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refusedCalls.Add(1)
	}))
	defer refused.Close()
	cdn := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentCalls.Add(1)
		if r.URL.Path != "/file/example" || r.URL.RawQuery != "signature=v%2f%2B&access_token="+token ||
			r.Header.Get("Authorization") != "" || r.Header.Get("User-Agent") != "pan.baidu.com" ||
			r.Header.Get("Referer") != "" {
			t.Error("credential, signed query or headers differ from policy")
			http.Error(w, "", 400)
			return
		}
		if mode.Load() == 2 {
			http.Redirect(w, r, refused.URL+"/file/blocked?access_token="+token, http.StatusFound)
			return
		}
		if mode.Load() == 3 {
			fmt.Fprint(w, "untrue file bytes") // equal length but wrong MD5
			return
		}
		fmt.Fprint(w, blob)
	}))
	defer cdn.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		metaN := metadataCalls.Add(1)
		q := r.URL.Query()
		linkRequested := metaN == 1 && q.Get("dlink") == "1"
		proofRequested := metaN == 2 && !q.Has("dlink")
		if r.URL.Path != "/rest/2.0/xpan/multimedia" || q.Get("method") != "filemetas" || q.Get("fsids") != "[42]" ||
			q.Get("access_token") != token || (!linkRequested && !proofRequested) {
			t.Error("incorrect metadata request")
		}
		path := "/approved/item.txt"
		if mode.Load() == 1 || mode.Load() == 5 && metaN == 2 {
			path = "/neighbor/item.txt"
		}
		dlink := cdn.URL + "/file/example?signature=v%2f%2B"
		if mode.Load() == 4 {
			dlink = refused.URL + "/file/blocked"
		}
		if mode.Load() == 6 {
			dlink += "&access_token=foreign"
		}
		if metaN == 2 {
			switch mode.Load() {
			case 7:
				fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":%q,"isdir":0,"filename":"item.txt","size":%d}]}`, path, len(blob))
				return
			case 8:
				fmt.Fprint(w, `{"errno":-6}`)
				return
			}
			fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":%q,"isdir":0,"filename":"item.txt","size":%d,"md5":"%x"}]}`, path, len(blob), md5.Sum([]byte(blob)))
			return
		}
		if mode.Load() == 9 {
			dlink = ""
		}
		fmt.Fprintf(w, `{"errno":0,"list":[{"fs_id":42,"path":%q,"isdir":0,"filename":"item.txt","size":%d,"md5":"%x","dlink":%q}]}`, path, len(blob), md5.Sum([]byte(blob)), dlink)
	}))
	defer api.Close()
	roots := x509.NewCertPool()
	for _, fixture := range []*httptest.Server{api, cdn, refused} {
		roots.AddCert(fixture.Certificate())
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer tr.CloseIdleConnections()
	client, err := newBaiduApprovedCatalog(api.URL, "/approved", token, tr)
	if err != nil {
		t.Fatal(err)
	}
	client.downloadOrigin = cdn.URL
	if !client.Features().VerifiedBinaryDownload {
		t.Fatal("adapter is missing verified download capability")
	}
	got, err := client.Download(context.Background(), "42")
	if err != nil || string(got.Data) != blob || got.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(blob))) ||
		got.Entry.ID != "42" || metadataCalls.Load() != 2 || contentCalls.Load() != 1 {
		t.Fatalf("scoped byte download not verified: %v", err)
	}
	for _, check := range []struct{ mode, calls int32 }{{1, 0}, {2, 1}, {3, 1}, {4, 0}, {5, 1}, {6, 0}, {7, 1}, {8, 1}, {9, 0}} {
		mode.Store(check.mode)
		metadataCalls.Store(0)
		contentCalls.Store(0)
		got, err := client.Download(context.Background(), "42")
		if err == nil || len(got.Data) != 0 || contentCalls.Load() != check.calls || refusedCalls.Load() != 0 ||
			strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "signature") {
			t.Fatalf("mode %d left the acceptance fence: %v", check.mode, err)
		}
	}
}
