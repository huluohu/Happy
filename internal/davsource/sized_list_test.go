package davsource

import (
	"fmt"
	"net/url"
	"testing"
)

func TestSizedListRejectsMissingOrAmbiguousFileEvidence(t *testing.T) {
	source, _ := url.Parse("https://127.0.0.1:8443/root/")
	xml := func(props string) []byte {
		return []byte(fmt.Sprintf(`<d:multistatus xmlns:d="DAV:"><d:response><d:href>/root/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response><d:response><d:href>/root/file</d:href><d:propstat><d:prop><d:resourcetype/>%s</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>`, props))
	}
	tag := `<d:getetag>"exact"</d:getetag>`
	size := `<d:getcontentlength>0</d:getcontentlength>`
	for _, props := range []string{tag, size, tag + size + size, tag + `<d:getcontentlength>+4</d:getcontentlength>`, size + `<d:getetag>W/"weak"</d:getetag>`} {
		if _, err := decodeListRows(source, xml(props), true, true); err == nil {
			t.Fatal("ambiguous metadata accepted", props)
		}
	}
	rows, err := decodeListRows(source, xml(tag+size), true, true)
	if err != nil || len(rows) != 1 || rows[0].Size != 0 || rows[0].ETag != `"exact"` {
		t.Fatal(rows, err)
	}
	if old, err := decodeList(source, xml(tag), true); err != nil || len(old) != 1 || old[0].ETag != `"exact"` {
		t.Fatal("old mode became incompatible", old, err)
	}
}
