package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectoryPairGrantOnlyForBaidu(t *testing.T) {
	grant := strings.Repeat("a", 43)
	for _, tc := range []struct {
		baidu bool
		body  string
		ok    bool
		pin   bool
	}{
		{true, `{"remote":"/approved"}`, true, false},
		{false, `{"remote":"/approved"}`, true, false},
		{true, `{"remote":"/approved","grant":"` + grant + `"}`, true, true},
		{false, `{"remote":"/approved","grant":"` + grant + `"}`, false, false},
		{true, `{"grant":null}`, false, false},
		{true, `{"grant":""}`, false, false},
		{true, `{"grant":"short"}`, false, false},
		{true, `{"Grant":"` + grant + `"}`, false, false},
		{true, `{"grant":"` + grant + `","grant":"` + grant + `"}`, false, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		in, ok := decodeDirectoryPair(rec, r, tc.baidu)
		if ok != tc.ok || (!ok && rec.Code != http.StatusBadRequest) ||
			(ok && (in.Remote != "/approved" || (in.Grant != nil) != tc.pin || (tc.pin && *in.Grant != grant))) {
			t.Fatal("directory pair grant contract changed")
		}
	}
}
