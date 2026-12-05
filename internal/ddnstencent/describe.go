// Package ddnstencent models Tencent Cloud DNSPod API 3.0 observation.
// It does not have a network transport, credentials, or a mutation path.
package ddnstencent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"happy.local/happy/internal/jsonbound"
)

const describeResponseLimit = 64 << 10

var (
	errSelection   = errors.New("tencent_dnspod_selection_invalid")
	errObservation = errors.New("tencent_dnspod_observation_unavailable")
	dnsLabel       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	letter         = regexp.MustCompile(`[a-z]`)
	lineIdentity   = regexp.MustCompile(`^[0-9]{1,16}(?:=[0-9]{1,16})?$`)
	requestID      = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
)

// Selection is one operator-chosen existing record and its expected identity.
// DomainID is a readback check, not a field in the DescribeRecord input.
type Selection struct {
	Domain    string
	DomainID  uint64
	RecordID  uint64
	SubDomain string
	Type      string
	LineID    string
}

// DescribeRequest is unsigned protocol metadata. It does not represent a
// dispatched request or imply any provider authority.
type DescribeRequest struct {
	Scheme      string
	Host        string
	Path        string
	Method      string
	Action      string // X-TC-Action
	Version     string // X-TC-Version
	ContentType string
	Body        []byte
}

type Observation struct {
	Value   netip.Addr
	TTL     uint32
	Enabled bool
}

func canonicalName(value string) bool {
	if len(value) < 1 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func validSelection(s Selection) bool {
	_, suffix, hasDot := strings.Cut(s.Domain, ".")
	if !hasDot || !canonicalName(s.Domain) ||
		!letter.MatchString(suffix[strings.LastIndexByte(suffix, '.')+1:]) ||
		s.DomainID == 0 || s.RecordID == 0 ||
		(s.Type != "A" && s.Type != "AAAA") || !lineIdentity.MatchString(s.LineID) {
		return false
	}
	return s.SubDomain == "@" ||
		(canonicalName(s.SubDomain) && len(s.SubDomain)+1+len(s.Domain) <= 253)
}

func BuildDescribeRecord(s Selection) (DescribeRequest, error) {
	if !validSelection(s) {
		return DescribeRequest{}, errSelection
	}
	body, err := json.Marshal(struct {
		Domain   string `json:"Domain"`
		RecordID uint64 `json:"RecordId"`
	}{s.Domain, s.RecordID})
	if err != nil {
		return DescribeRequest{}, errSelection
	}
	return DescribeRequest{
		Scheme: "https", Host: "dnspod.tencentcloudapi.com", Path: "/", Method: "POST",
		Action: "DescribeRecord", Version: "2021-03-23",
		ContentType: "application/json", Body: body,
	}, nil
}

// object checks duplicate and unexpected keys on the small provider envelope.
// Optional documented record metadata is not included in the observation.
func object(raw []byte, keys ...string) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(keys))
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || !slices.Contains(keys, name) || fields[name] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		fields[name] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	var extra json.RawMessage
	if d.Decode(&extra) != io.EOF {
		return nil, false
	}
	return fields, true
}

func field[T string | uint64 | uint32](fields map[string]json.RawMessage, key string) (*T, bool) {
	var decoded *T
	err := json.Unmarshal(fields[key], &decoded)
	return decoded, err == nil && decoded != nil
}

// DecodeDescribeRecord accepts only an observation matching the explicit
// selection. Bytes alone cannot prove ownership, provenance or freshness.
func DecodeDescribeRecord(s Selection, raw []byte) (Observation, error) {
	if !validSelection(s) {
		return Observation{}, errSelection
	}
	if len(raw) == 0 || len(raw) > describeResponseLimit ||
		!utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return Observation{}, errObservation
	}
	envelope, valid := object(raw, "Response")
	if !valid {
		return Observation{}, errObservation
	}
	response, valid := object(envelope["Response"], "RequestId", "RecordInfo", "Error")
	id, hasID := field[string](response, "RequestId")
	if !valid || !hasID || !requestID.MatchString(*id) || response["Error"] != nil {
		return Observation{}, errObservation
	}
	record, valid := object(response["RecordInfo"],
		"Id", "DomainId", "SubDomain", "RecordType", "RecordLine", "RecordLineId",
		"Value", "TTL", "Enabled", "Weight", "MX", "MonitorStatus", "Remark", "UpdatedOn")
	if !valid {
		return Observation{}, errObservation
	}
	recordID, hasRecordID := field[uint64](record, "Id")
	domainID, hasDomainID := field[uint64](record, "DomainId")
	subDomain, hasSubDomain := field[string](record, "SubDomain")
	recordType, hasType := field[string](record, "RecordType")
	lineID, hasLine := field[string](record, "RecordLineId")
	value, hasValue := field[string](record, "Value")
	ttl, hasTTL := field[uint32](record, "TTL")
	enabled, hasEnabled := field[uint32](record, "Enabled")
	if !hasRecordID || *recordID != s.RecordID || !hasDomainID || *domainID != s.DomainID ||
		!hasSubDomain || *subDomain != s.SubDomain || !hasType || *recordType != s.Type ||
		!hasLine || *lineID != s.LineID || !hasValue || !hasTTL || !hasEnabled || *enabled > 1 {
		return Observation{}, errObservation
	}
	addr, err := netip.ParseAddr(*value)
	if err != nil || addr.Zone() != "" || addr.Is4In6() || (s.Type == "A") != addr.Is4() {
		return Observation{}, errObservation
	}
	return Observation{Value: addr, TTL: *ttl, Enabled: *enabled == 1}, nil
}
