package ddnstencent

import (
	"net/netip"
	"strings"
	"testing"
)

func fixtureSelection() Selection {
	return Selection{
		Domain: "example.test", DomainID: 7001, RecordID: 2401,
		SubDomain: "home", Type: "A", LineID: "90=0",
	}
}

const fixtureDescribe = `{"Response":{"RequestId":"synthetic-request-1","RecordInfo":{"Id":2401,"SubDomain":"home","RecordType":"A","RecordLine":"synthetic label","RecordLineId":"90=0","Value":"192.0.2.7","Weight":null,"MX":0,"TTL":600,"Enabled":1,"MonitorStatus":"","Remark":"fixture note","UpdatedOn":"2026-01-01 00:00:00","DomainId":7001}}}`

func TestDescribeRecordProjectionUsesOnlyFixedOfficialContract(t *testing.T) {
	req, err := BuildDescribeRecord(fixtureSelection())
	if err != nil {
		t.Fatal("valid local selection rejected")
	}
	if req.Scheme != "https" || req.Host != "dnspod.tencentcloudapi.com" || req.Method != "POST" || req.Path != "/" ||
		req.Action != "DescribeRecord" || req.Version != "2021-03-23" ||
		req.ContentType != "application/json" ||
		string(req.Body) != `{"Domain":"example.test","RecordId":2401}` {
		t.Fatal("request shape differs from exact provider projection")
	}
}

func TestDescribeRecordProjectsOnlyMatchedExistingRecord(t *testing.T) {
	selected := fixtureSelection()
	note, err := DecodeDescribeRecord(selected, []byte(fixtureDescribe))
	if err != nil || note.Value != netip.MustParseAddr("192.0.2.7") || note.TTL != 600 || !note.Enabled {
		t.Fatal("valid matched observation was not accepted")
	}
	selected.Type = "AAAA"
	ipv6 := strings.NewReplacer(`"A"`, `"AAAA"`, "192.0.2.7", "2001:0db8:0000::7", `"Enabled":1`, `"Enabled":0`).Replace(fixtureDescribe)
	note, err = DecodeDescribeRecord(selected, []byte(ipv6))
	if err != nil || note.Value.String() != "2001:db8::7" || note.Enabled {
		t.Fatal("valid disabled IPv6 observation was not projected")
	}
}

func TestDescribeRecordRequiresAllSelectedIdentityAndResultFields(t *testing.T) {
	for _, pair := range [][2]string{
		{`"Id":2401`, `"Id":2402`},
		{`"DomainId":7001`, `"DomainId":7002`},
		{`"SubDomain":"home"`, `"SubDomain":"other"`},
		{`"RecordLineId":"90=0"`, `"RecordLineId":"0"`},
		{`"RecordType":"A"`, `"RecordType":"AAAA"`},
		{`"Enabled":1`, `"Enabled":null`},
		{`"TTL":600`, `"TTL":null`},
		{`"Value":"192.0.2.7"`, `"Value":"2001:db8::7"`},
	} {
		raw := strings.Replace(fixtureDescribe, pair[0], pair[1], 1)
		if _, err := DecodeDescribeRecord(fixtureSelection(), []byte(raw)); err == nil {
			t.Fatal("unmatched or incomplete record was accepted")
		}
	}
}

func TestDescribeRecordSupportsBoundedCanonicalSelectionsOnly(t *testing.T) {
	for _, domain := range []string{"", "example.test.", "EXAMPLE.test", "localhost", "127.0.0.1", "https://example.test"} {
		sel := fixtureSelection()
		sel.Domain = domain
		if _, err := BuildDescribeRecord(sel); err == nil {
			t.Fatal("noncanonical selection was accepted")
		}
	}
	sel := fixtureSelection()
	sel.SubDomain = "@"
	sel.LineID = "0"
	if _, err := BuildDescribeRecord(sel); err != nil {
		t.Fatal("explicit apex and default line were refused")
	}
	for _, raw := range []string{
		`{"Response":{"Error":{"Code":"SyntheticFixture","Message":"no record"},"RequestId":"synthetic-request-2"}}`,
		fixtureDescribe + "\n{}",
		strings.Replace(fixtureDescribe, `"Id":2401`, `"Id":2401,"Id":2401`, 1),
		fixtureDescribe + strings.Repeat(" ", 65536),
	} {
		if _, err := DecodeDescribeRecord(fixtureSelection(), []byte(raw)); err == nil {
			t.Fatal("non-observation envelope was accepted")
		}
	}
}
