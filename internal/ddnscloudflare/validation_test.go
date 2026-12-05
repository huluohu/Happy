package ddnscloudflare

import (
	"errors"
	"strings"
	"testing"
)

func TestPureCanonicalValidation(t *testing.T) {
	for _, r := range []Record{record, {ZoneID: record.ZoneID, RecordID: record.RecordID, Name: "xn--bcher-kva.example", Type: "AAAA"}} {
		if e := ValidateRecord(r); e != nil {
			t.Fatal("canonical identity rejected", e)
		}
		ip := "192.0.2.1"
		if r.Type == "AAAA" {
			ip = "2001:db8::1"
		}
		if e := ValidateContent(r, ip); e != nil {
			t.Fatal("canonical content rejected", e)
		}
	}
	bad := record
	bad.Name = "xn--0.example"
	if !errors.Is(ValidateRecord(bad), ErrInvalid) {
		t.Fatal("invalid IDNA")
	}
	bad = record
	bad.Name = strings.Repeat("x", 254)
	if !errors.Is(ValidateRecord(bad), ErrInvalid) {
		t.Fatal("oversized name")
	}
	bad = record
	bad.ZoneID = "../"
	if !errors.Is(ValidateContent(bad, "192.0.2.1"), ErrInvalid) {
		t.Fatal("content bypassed identity")
	}
	for _, ip := range []string{"::1", "192.0.2.01", "192.0.2.1 ", "::ffff:192.0.2.1"} {
		if !errors.Is(ValidateContent(record, ip), ErrInvalid) {
			t.Fatal("noncanonical/family content accepted")
		}
	}
}
