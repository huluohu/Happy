package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"reflect"
	"strings"
)

// CloudflareDNSIntent is non-secret evidence, never a replay authorization.
type CloudflareDNSIntent struct {
	Provider      string `json:"provider"`
	CredentialRef string `json:"credentialRef"`
	ZoneID        string `json:"zoneId"`
	RecordID      string `json:"recordId"`
	RecordName    string `json:"recordName"`
	RecordType    string `json:"recordType"`
	Before        string `json:"before"`
	After         string `json:"after"`
	ConfigDigest  string `json:"configDigest"`
}

func (m *CloudflareDNSIntent) UnmarshalJSON(raw []byte) error {
	keys := []string{"provider", "credentialRef", "zoneId", "recordId", "recordName", "recordType", "before", "after", "configDigest"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("cloudflare_dns_evidence_invalid")
	}
	type plain CloudflareDNSIntent
	var p plain
	if json.Unmarshal(raw, &p) != nil || !validCloudflareDNSIntent((*CloudflareDNSIntent)(&p)) {
		return fail("cloudflare_dns_evidence_invalid")
	}
	*m = CloudflareDNSIntent(p)
	return nil
}
func validCloudflareDNSIntent(m *CloudflareDNSIntent) bool {
	if m == nil || !validWOLHex(m.ConfigDigest, 64) {
		return false
	}
	c := CloudflareDNSConfig{Provider: m.Provider, CredentialRef: m.CredentialRef, ZoneID: m.ZoneID, RecordID: m.RecordID, RecordName: m.RecordName, RecordType: m.RecordType, Content: m.After}
	_, e := canonicalCloudflareDNS(c)
	return e == nil && ddnscloudflare.ValidateContent(ddnscloudflare.Record{ZoneID: m.ZoneID, RecordID: m.RecordID, Name: m.RecordName, Type: m.RecordType}, m.Before) == nil
}
func copyCloudflareDNSIntent(m *CloudflareDNSIntent) *CloudflareDNSIntent {
	if m == nil {
		return nil
	}
	v := *m
	return &v
}
func taggedCloudflareDNS(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return true
	}
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return true
		}
		k, ok := token.(string)
		if !ok {
			return true
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return true
		}
		if strings.EqualFold(k, "cloudflareDNS") {
			return true
		}
		if strings.EqualFold(k, "operation") || strings.EqualFold(k, "action") {
			var op string
			json.Unmarshal(v, &op)
			if op == cloudflareDNSUpdateOperation {
				return true
			}
		}
	}
	return false
}
func validCloudflareDNSJob(j Job) bool {
	if j.Operation != cloudflareDNSUpdateOperation || !validCloudflareDNSIntent(j.CloudflareDNS) || !namePattern.MatchString(j.Service) || !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !validWOLHex(j.Digest, 64) || j.Actor == "" || j.At.IsZero() || j.At.Location().String() != "UTC" || j.Version == 0 || j.Version > configurationMaxVersion {
		return false
	}
	switch j.Status {
	case "running":
		return j.Code == ""
	case "succeeded":
		return j.Code == "ddns_provider_response_verified"
	case "unknown":
		return j.Code == "ddns_provider_unknown" || j.Code == "persistence_uncertain" || j.Code == "interrupted"
	}
	return false
}
func validateCloudflareDNSJobJSON(raw []byte, j Job) error {
	keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "cloudflareDNS"}
	allowed := append(append([]string{}, keys...), "code")
	if _, e := wolExactObject(raw, allowed, keys); e != nil || !validCloudflareDNSJob(j) {
		return fail("cloudflare_dns_evidence_invalid")
	}
	return nil
}
func validateCloudflareDNSAuditJSON(raw []byte, a Audit) error {
	keys := []string{"jobId", "actor", "action", "digest", "status", "at", "service", "cloudflareDNS"}
	if _, e := wolExactObject(raw, keys, keys); e != nil {
		return fail("cloudflare_dns_evidence_invalid")
	}
	if !validCloudflareDNSIntent(a.CloudflareDNS) || !validWOLHex(a.JobID, 48) || !validWOLHex(a.Digest, 64) || a.Actor == "" || !namePattern.MatchString(a.Service) || a.At.IsZero() || a.At.Location().String() != "UTC" || a.Action != cloudflareDNSUpdateOperation && a.Action != "recovery" || a.Status != "running" && a.Status != "unknown" && a.Status != "succeeded" || a.Action == "recovery" && a.Status != "unknown" {
		return fail("cloudflare_dns_evidence_invalid")
	}
	return nil
}

func cloudflareDNSIntentDigest(service string, version uint64, m *CloudflareDNSIntent) string {
	raw, _ := json.Marshal(struct {
		Operation string               `json:"operation"`
		Service   string               `json:"service"`
		Version   uint64               `json:"version"`
		Intent    *CloudflareDNSIntent `json:"intent"`
	}{cloudflareDNSUpdateOperation, service, version, m})
	sum := sha256.Sum256(append([]byte("happy.cloudflare.intent.v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func validateCloudflareDNSEvidenceState(s diskState) error {
	bad := func() error { return fail("cloudflare_dns_evidence_invalid") }
	jobs := map[string]Job{}
	counts := map[string]int{}
	plans := map[string]bool{}
	for _, j := range s.Jobs {
		counts[j.ID]++
	}
	for _, j := range s.Jobs {
		if j.CloudflareDNS == nil && j.Operation != cloudflareDNSUpdateOperation {
			continue
		}
		raw, e := json.Marshal(j)
		if e != nil || s.Schema < 35 || validateCloudflareDNSJobJSON(raw, j) != nil || j.Version > s.Version || j.Digest != cloudflareDNSIntentDigest(j.Service, j.Version, j.CloudflareDNS) || counts[j.ID] != 1 || plans[j.PlanID] {
			return bad()
		}
		c := j.CloudflareDNS
		spec := Spec{Kind: "ddns", Name: j.Service, Enabled: true, CloudflareDNS: &CloudflareDNSConfig{Provider: c.Provider, CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID, RecordName: c.RecordName, RecordType: c.RecordType, Content: c.After}}
		if c.ConfigDigest != digest(spec) {
			return bad()
		}
		jobs[j.ID] = j
		plans[j.PlanID] = true
	}
	keyCount := map[string]int{}
	for key, id := range s.Keys {
		if j, ok := jobs[id]; ok {
			if !strings.HasPrefix(key, j.Actor+":") || len(key)-len(j.Actor)-1 < 3 || len(key)-len(j.Actor)-1 > 128 {
				return bad()
			}
			keyCount[id]++
		}
	}
	audits := map[string][]Audit{}
	for _, a := range s.Audit {
		j, exists := jobs[a.JobID]
		if !exists && a.CloudflareDNS == nil && a.Action != cloudflareDNSUpdateOperation {
			continue
		}
		raw, e := json.Marshal(a)
		if e != nil || !exists || validateCloudflareDNSAuditJSON(raw, a) != nil || a.Actor != j.Actor || a.Service != j.Service || a.Digest != j.Digest || !reflect.DeepEqual(a.CloudflareDNS, j.CloudflareDNS) {
			return bad()
		}
		prior := audits[j.ID]
		if len(prior) == 0 {
			if a.Status != "running" || a.Action != cloudflareDNSUpdateOperation || !a.At.Equal(j.At) {
				return bad()
			}
		} else {
			if len(prior) != 1 || a.Status == "running" || a.At.Before(prior[0].At) || a.Action == "recovery" && j.Code != "interrupted" || a.Action != "recovery" && j.Code == "interrupted" {
				return bad()
			}
		}
		audits[j.ID] = append(prior, a)
	}
	for id, j := range jobs {
		as := audits[id]
		if keyCount[id] != 1 || len(as) == 0 || as[len(as)-1].Status != j.Status || j.Status == "running" && len(as) != 1 || j.Status != "running" && len(as) != 2 {
			return bad()
		}
	}
	return nil
}
