package autoddnsmodel

import (
	"bytes"
	"crypto/sha256"
	hexencoding "encoding/hex"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"happy.local/happy/internal/jsonbound"
	"happy.local/happy/internal/publicipdiscovery"
	"io"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

type TargetEvidence struct {
	Provider      string `json:"provider"`
	CredentialRef string `json:"credentialRef"`
	ZoneID        string `json:"zoneId"`
	RecordID      string `json:"recordId"`
	RecordName    string `json:"recordName"`
	RecordType    string `json:"recordType"`
	ConfigDigest  string `json:"configDigest"`
}
type ObservationEvidence struct {
	Source     string `json:"source"`
	Family     string `json:"family"`
	Address    string `json:"address"`
	ObservedAt string `json:"observedAt"`
}
type RunEvidence struct {
	ID              string               `json:"id"`
	PolicyID        string               `json:"policyId"`
	InstanceID      string               `json:"instanceId"`
	Revision        uint64               `json:"revision"`
	RunSeq          uint64               `json:"runSeq"`
	Actor           string               `json:"actor"`
	Service         string               `json:"service"`
	ConfigVersion   uint64               `json:"configVersion"`
	DueAt           string               `json:"dueAt"`
	StartedAt       string               `json:"startedAt"`
	FinishedAt      *string              `json:"finishedAt"`
	PatchPreparedAt *string              `json:"patchPreparedAt"`
	Phase           string               `json:"phase"`
	Status          string               `json:"status"`
	Code            string               `json:"code"`
	Target          TargetEvidence       `json:"target"`
	Observation     *ObservationEvidence `json:"observation"`
	Before          *string              `json:"before"`
	After           *string              `json:"after"`
	IntentDigest    *string              `json:"intentDigest"`
}
type FullFence struct {
	State string      `json:"state"`
	Run   RunEvidence `json:"run"`
}
type Evidence struct {
	Run   RunEvidence `json:"run"`
	Fence *FullFence  `json:"fence"`
}

const maxEvidenceBytes = 16384

func textField(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validRef(s string) bool {
	if len(s) < 1 || len(s) > 32 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
func recordOf(t TargetEvidence) ddnscloudflare.Record {
	return ddnscloudflare.Record{ZoneID: t.ZoneID, RecordID: t.RecordID, Name: t.RecordName, Type: t.RecordType}
}
func commonRun(r RunEvidence) bool {
	if !hex(r.ID, 48) || !hex(r.PolicyID, 48) || !hex(r.InstanceID, 48) || r.Revision == 0 || r.Revision > MaxCounter || r.RunSeq == 0 || r.RunSeq > MaxCounter || r.ConfigVersion == 0 || r.ConfigVersion > 1<<60 || !textField(r.Actor, 128) || !textField(r.Service, 128) {
		return false
	}
	t := r.Target
	if t.Provider != "cloudflare-v1" || !validRef(t.CredentialRef) || !hex(t.ConfigDigest, 64) || ddnscloudflare.ValidateRecord(recordOf(t)) != nil {
		return false
	}
	due, e := ParseUTC(r.DueAt)
	if e != nil {
		return false
	}
	start, e := ParseUTC(r.StartedAt)
	if e != nil || start.Before(due) {
		return false
	}
	end := start
	hasEnd := false
	if r.FinishedAt != nil {
		end, e = ParseUTC(*r.FinishedAt)
		if e != nil || end.Before(start) {
			return false
		}
		hasEnd = true
	}
	if r.PatchPreparedAt != nil {
		p, e := ParseUTC(*r.PatchPreparedAt)
		if e != nil || p.Before(start) || hasEnd && p.After(end) {
			return false
		}
	}
	if r.Observation != nil {
		o := r.Observation
		family := publicipdiscovery.IPv4
		source := "ipify-ipv4-v1"
		if t.RecordType == "AAAA" {
			family = publicipdiscovery.IPv6
			source = "ipify-ipv6-v1"
		}
		if o.Source != source || o.Family != string(family) || !publicipdiscovery.ValidateAddress(family, o.Address) {
			return false
		}
		at, e := ParseUTC(o.ObservedAt)
		if e != nil || at.Before(start) || hasEnd && at.After(end) {
			return false
		}
		if r.PatchPreparedAt != nil {
			p, _ := ParseUTC(*r.PatchPreparedAt)
			if at.After(p) {
				return false
			}
		}
	}
	if r.Before != nil && (r.Observation == nil || ddnscloudflare.ValidateContent(recordOf(t), *r.Before) != nil) {
		return false
	}
	if r.After != nil && ddnscloudflare.ValidateContent(recordOf(t), *r.After) != nil {
		return false
	}
	return true
}

// IntentDigestFor returns deterministic integrity data, not authenticated
// authorization or proof that a request occurred. No provider/client is created.
func IntentDigestFor(r RunEvidence) (string, error) {
	if !commonRun(r) || r.Observation == nil || r.Before == nil || r.After == nil || *r.After != r.Observation.Address || *r.Before == *r.After {
		return "", ErrInvalid
	}
	// Explicit tuple freezes canonical encoding independently from phase/status.
	tuple := struct {
		ID            string              `json:"id"`
		PolicyID      string              `json:"policyId"`
		InstanceID    string              `json:"instanceId"`
		Revision      uint64              `json:"revision"`
		RunSeq        uint64              `json:"runSeq"`
		Actor         string              `json:"actor"`
		Service       string              `json:"service"`
		ConfigVersion uint64              `json:"configVersion"`
		DueAt         string              `json:"dueAt"`
		Target        TargetEvidence      `json:"target"`
		Observation   ObservationEvidence `json:"observation"`
		Before        string              `json:"before"`
		After         string              `json:"after"`
	}{r.ID, r.PolicyID, r.InstanceID, r.Revision, r.RunSeq, r.Actor, r.Service, r.ConfigVersion, r.DueAt, r.Target, *r.Observation, *r.Before, *r.After}
	b, e := json.Marshal(tuple)
	if e != nil {
		return "", ErrInvalid
	}
	h := sha256.Sum256(append([]byte("auto-ddns-intent-v1\x00"), b...))
	return hexencoding.EncodeToString(h[:]), nil
}
func prePatch(r RunEvidence) bool {
	return r.After == nil && r.IntentDigest == nil && r.PatchPreparedAt == nil
}
func fullPatch(r RunEvidence) bool {
	if r.PatchPreparedAt == nil || r.IntentDigest == nil || !hex(*r.IntentDigest, 64) {
		return false
	}
	d, e := IntentDigestFor(r)
	return e == nil && d == *r.IntentDigest
}
func codeIn(code string, values ...string) bool {
	for _, v := range values {
		if code == v {
			return true
		}
	}
	return false
}
func ValidateEvidence(e Evidence) error {
	r := e.Run
	if !commonRun(r) {
		return ErrInvalid
	}
	expectedFence := ""
	switch r.Phase {
	case "reserved":
		if r.Status != "running" || r.Code != "auto_reserved" || r.FinishedAt != nil || r.Observation != nil || r.Before != nil || !prePatch(r) {
			return ErrInvalid
		}
	case "observing":
		if r.Status != "running" || r.Code != "auto_observing" || r.FinishedAt != nil || !prePatch(r) {
			return ErrInvalid
		}
	case "patch_prepared":
		if r.Status != "running" || r.Code != "auto_patch_prepared" || r.FinishedAt != nil || !fullPatch(r) {
			return ErrInvalid
		}
		expectedFence = "reserved"
	case "terminal":
		if r.FinishedAt == nil {
			return ErrInvalid
		}
		switch r.Status {
		case "no_op":
			if r.Code != "auto_noop" || r.Observation == nil || r.Before == nil || r.After == nil || *r.Before != r.Observation.Address || *r.After != r.Observation.Address || r.IntentDigest != nil || r.PatchPreparedAt != nil {
				return ErrInvalid
			}
		case "succeeded":
			if r.Code != "auto_verified" || !fullPatch(r) {
				return ErrInvalid
			}
		case "failed":
			if !codeIn(r.Code, "discovery_unavailable", "provider_read_unavailable", "auto_capacity") || !prePatch(r) {
				return ErrInvalid
			}
		case "cancelled":
			if r.Code == "pre_send_cancelled" {
				if !fullPatch(r) {
					return ErrInvalid
				}
			} else if !codeIn(r.Code, "cancelled", "interrupted", "clock_rollback", "auto_write_requires_review") || !prePatch(r) || (r.Code == "auto_write_requires_review" && (r.Observation == nil || r.Before == nil || *r.Before == r.Observation.Address)) {
				return ErrInvalid
			}
		case "unknown":
			if !codeIn(r.Code, "auto_provider_unknown", "persistence_uncertain", "interrupted", "clock_rollback", "authority_revoked") || !fullPatch(r) {
				return ErrInvalid
			}
			expectedFence = "unknown"
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if expectedFence == "" {
		if e.Fence != nil {
			return ErrInvalid
		}
	} else if e.Fence == nil || e.Fence.State != expectedFence || !reflect.DeepEqual(r, e.Fence.Run) {
		return ErrInvalid
	}
	return nil
}
func EncodeEvidence(e Evidence) ([]byte, error) {
	if ValidateEvidence(e) != nil {
		return nil, ErrInvalid
	}
	b, err := json.Marshal(e)
	if err != nil || len(b) > maxEvidenceBytes {
		return nil, ErrInvalid
	}
	return b, nil
}

// exactShape requires every declared field, including nullable pointer fields,
// and rejects escaped duplicate keys before encoding/json can overwrite them.
func exactShape(b []byte, t reflect.Type) bool {
	if t.Kind() == reflect.Pointer {
		if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
			return true
		}
		return exactShape(b, t.Elem())
	}
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return false
	}
	if t.Kind() != reflect.Struct {
		return true
	}
	allowed := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		allowed[strings.Split(f.Tag.Get("json"), ",")[0]] = f.Type
	}
	d := json.NewDecoder(bytes.NewReader(b))
	v, err := d.Token()
	if err != nil || v != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return false
		}
		s, ok := key.(string)
		ft, exists := allowed[s]
		if !ok || !exists || seen[s] {
			return false
		}
		seen[s] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || !exactShape(raw, ft) {
			return false
		}
	}
	v, err = d.Token()
	if err != nil || v != json.Delim('}') || len(seen) != len(allowed) {
		return false
	}
	_, err = d.Token()
	return err == io.EOF
}
func DecodeEvidence(b []byte) (Evidence, error) {
	var e Evidence
	if len(b) > maxEvidenceBytes || !utf8.Valid(b) || !jsonbound.ValidUnicodeEscapes(b) || !exactShape(b, reflect.TypeOf(e)) {
		return Evidence{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&e) != nil || ValidateEvidence(e) != nil {
		return Evidence{}, ErrInvalid
	}
	return e, nil
}

// RecoverEvidence is a pure recovery candidate, never a persistence operation.
// It cannot mint any pre-send proof, and never changes a terminal result.
func RecoverEvidence(e Evidence, at string) (Evidence, error) {
	now, err := ParseUTC(at)
	if err != nil {
		return Evidence{}, ErrInvalid
	}
	b, err := EncodeEvidence(e)
	if err != nil {
		return Evidence{}, err
	}
	out, err := DecodeEvidence(b)
	if err != nil {
		return Evidence{}, err
	}
	if out.Run.Phase == "terminal" {
		return out, nil
	}
	for _, s := range []*string{&out.Run.StartedAt, out.Run.PatchPreparedAt} {
		if s != nil {
			v, _ := ParseUTC(*s)
			if v.After(now) {
				now = v
			}
		}
	}
	if out.Run.Observation != nil {
		v, _ := ParseUTC(out.Run.Observation.ObservedAt)
		if v.After(now) {
			now = v
		}
	}
	rollback := now.Format(timeLayout) != at
	finished := now.Format(timeLayout)
	out.Run.FinishedAt = &finished
	phase := out.Run.Phase
	out.Run.Phase = "terminal"
	out.Run.Code = "interrupted"
	if rollback {
		out.Run.Code = "clock_rollback"
	}
	if phase == "patch_prepared" {
		out.Run.Status = "unknown"
		copyRun := out.Run
		out.Fence = &FullFence{State: "unknown", Run: copyRun}
	} else {
		out.Run.Status = "cancelled"
		out.Fence = nil
	}
	if ValidateEvidence(out) != nil {
		return Evidence{}, ErrInvalid
	}
	return out, nil
}
