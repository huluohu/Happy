package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/jsonbound"
	"happy.local/happy/internal/wolwire"
	"io"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const wolSendOperation = "wol.send"
const wolFeatureSchema = 18
const wolMaxSafeInteger = 1<<53 - 1

type WOLConfig struct {
	MAC             string `json:"mac"`
	InterfaceName   string `json:"interfaceName"`
	SourceIPv4      string `json:"sourceIPv4"`
	SubnetCIDR      string `json:"subnetCIDR"`
	Mode            string `json:"mode"`
	DestinationIPv4 string `json:"destinationIPv4"`
	Port            int    `json:"port"`
	Group           string `json:"group,omitempty"`
}
type WOLTarget struct {
	Config         WOLConfig `json:"config"`
	InterfaceIndex int       `json:"interfaceIndex"`
	PayloadBytes   int       `json:"payloadBytes"`
	Datagrams      int       `json:"datagrams"`
}
type WOLFrontier struct {
	Ordinal            uint64 `json:"ordinal"`
	UnknownCount       uint64 `json:"unknownCount"`
	UnknownDigest      string `json:"unknownDigest"`
	LatestUnknownJobID string `json:"latestUnknownJobId"`
}
type WOLReview struct {
	Target              WOLTarget   `json:"target"`
	Frontier            WOLFrontier `json:"frontier"`
	UnknownAcknowledged bool        `json:"unknownAcknowledged"`
}
type WOLIntent struct {
	Review  WOLReview `json:"review"`
	Ordinal uint64    `json:"ordinal"`
}
type WOLInterface struct {
	Index        int    `json:"index"`
	Name         string `json:"name"`
	SourceIPv4   string `json:"sourceIPv4"`
	SubnetCIDR   string `json:"subnetCIDR"`
	CanUnicast   bool   `json:"canUnicast"`
	CanBroadcast bool   `json:"canBroadcast"`
}
type WOLInterfaceResponse struct {
	Available  bool           `json:"available"`
	Reason     string         `json:"reason"`
	Interfaces []WOLInterface `json:"interfaces"`
}
type WOLAcknowledgment struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"expires"`
}
type WOLReceiptRead struct {
	Job           Job                `json:"job"`
	DeviceState   string             `json:"deviceState"`
	UnknownReview *WOLAcknowledgment `json:"unknownReview,omitempty"`
}
type WOLCancelResult struct {
	JobID           string `json:"jobId"`
	CancelRequested bool   `json:"cancelRequested"`
}

func (c WOLConfig) wire() wolwire.Config {
	return wolwire.Config{MAC: c.MAC, InterfaceName: c.InterfaceName, SourceIPv4: c.SourceIPv4, SubnetCIDR: c.SubnetCIDR, Mode: c.Mode, DestinationIPv4: c.DestinationIPv4, Port: c.Port}
}
func (t WOLTarget) wire() wolwire.Target {
	return wolwire.Target{Config: t.Config.wire(), InterfaceIndex: t.InterfaceIndex, PayloadBytes: t.PayloadBytes, Datagrams: t.Datagrams}
}

var wolGroupPattern = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} _-]{0,31}$`)

func validWOLGroup(group string) bool {
	return len(group) <= 128 && wolGroupPattern.MatchString(group) &&
		!strings.HasSuffix(group, " ") && norm.NFC.IsNormalString(group)
}

func normalizeWOL(c WOLConfig) (WOLConfig, error) {
	n, e := wolwire.NormalizeConfig(c.wire())
	if e != nil || c.Group != "" && !validWOLGroup(c.Group) {
		return WOLConfig{}, fail("wol_invalid")
	}
	c.MAC = n.MAC
	return c, nil
}
func validateWOL(s Spec) error {
	if s.Kind != "wol" {
		if s.WOL != nil {
			return fail("wol_invalid")
		}
		return nil
	}
	if s.WOL == nil || !namePattern.MatchString(s.Name) {
		return fail("wol_invalid")
	}
	c, e := normalizeWOL(*s.WOL)
	if e != nil || c != *s.WOL || !reflect.DeepEqual(s, Spec{Kind: "wol", Name: s.Name, Enabled: s.Enabled, WOL: &c}) {
		return fail("wol_invalid")
	}
	return nil
}
func validWOLHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func validWOLTarget(t WOLTarget) bool {
	c, e := normalizeWOL(t.Config)
	return e == nil && c == t.Config && t.InterfaceIndex >= 1 && int64(t.InterfaceIndex) <= 2147483647 && t.PayloadBytes == 102 && t.Datagrams == 1
}
func validWOLFrontier(f WOLFrontier) bool {
	return f.Ordinal <= 10000 && f.UnknownCount <= f.Ordinal && validWOLHex(f.UnknownDigest, 64) && ((f.UnknownCount == 0 && f.LatestUnknownJobID == "") || (f.UnknownCount > 0 && validWOLHex(f.LatestUnknownJobID, 48)))
}
func validWOLNotSent(code string) bool {
	switch code {
	case "wol_cancelled", "wol_deadline", "wol_prepare_failed", "wol_interface_changed", "wol_authority_changed", "wol_config_changed", "wol_approval_expired", "wol_frontier_conflict", "wol_network_blocked", "wol_platform_unsupported":
		return true
	}
	return false
}
func validWOLCode(code string) bool {
	return validWOLNotSent(code) || code == "wol_socket_accepted" || code == "wol_send_unknown"
}
func validWOLJob(j Job) bool {
	if j.Operation != wolSendOperation {
		return j.WOL == nil
	}
	if j.WOL == nil || !validWOLHex(j.ID, 48) || !validWOLHex(j.PlanID, 48) || !namePattern.MatchString(j.Service) || j.Actor == "" || len(j.Actor) > 256 || j.Version > wolMaxSafeInteger || j.At.IsZero() || j.At.Year() < 1 || j.At.Year() > 9999 || j.At.Location() != time.UTC || j.RestoreVersion != 0 || j.STUN != nil || j.SessionSelection != nil {
		return false
	}
	r := j.WOL.Review
	if !validWOLTarget(r.Target) || !validWOLFrontier(r.Frontier) || r.UnknownAcknowledged != (r.Frontier.UnknownCount > 0) || j.WOL.Ordinal != r.Frontier.Ordinal+1 || j.WOL.Ordinal > 10000 {
		return false
	}
	if r.Frontier.UnknownCount == 0 {
		empty, _ := wolFrontier(nil, r.Target.Config.MAC)
		if r.Frontier.UnknownDigest != empty.UnknownDigest {
			return false
		}
	}
	s := Spec{Kind: "wol", Name: j.Service, Enabled: true, WOL: &r.Target.Config}
	if j.Digest != digest(s) {
		return false
	}
	switch j.Status {
	case "running":
		return j.Code == ""
	case "succeeded":
		return j.Code == "wol_socket_accepted"
	case "failed":
		return validWOLNotSent(j.Code)
	case "unknown":
		return j.Code == "wol_send_unknown" || j.Code == "interrupted" || j.Code == "persistence_uncertain"
	}
	return false
}

// Exactness is deliberately limited to the new WoL shapes. Legacy objects retain
// their prior decoder semantics; private and HTTP decoding share this boundary.
func wolExactObject(raw []byte, allowed, required []string) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return nil, fail("wol_invalid")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, fail("wol_invalid")
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		if e != nil || !ok {
			return nil, fail("wol_invalid")
		}
		found := false
		for _, v := range allowed {
			if k == v {
				found = true
				break
			}
		}
		if _, exists := m[k]; !found || exists {
			return nil, fail("wol_invalid")
		}
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, fail("wol_invalid")
		}
		m[k] = v
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return nil, fail("wol_invalid")
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return nil, fail("wol_invalid")
	}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, fail("wol_invalid")
		}
	}
	return m, nil
}
func wolExactDecode(raw []byte, out any) error {
	typ := reflect.TypeOf(out).Elem()
	fields := []string{}
	for i := 0; i < typ.NumField(); i++ {
		fields = append(fields, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	if _, e := wolExactObject(raw, fields, fields); e != nil {
		return e
	}
	return json.Unmarshal(raw, out)
}
func (c *WOLConfig) UnmarshalJSON(raw []byte) error {
	type plain WOLConfig
	required := []string{"mac", "interfaceName", "sourceIPv4", "subnetCIDR", "mode", "destinationIPv4", "port"}
	fields, e := wolExactObject(raw, append(required, "group"), required)
	if e != nil {
		return e
	}
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	if _, present := fields["group"]; present && !validWOLGroup(v.Group) {
		return fail("wol_invalid")
	}
	*c = WOLConfig(v)
	return nil
}
func (c *WOLTarget) UnmarshalJSON(raw []byte) error {
	type plain WOLTarget
	var v plain
	if e := wolExactDecode(raw, &v); e != nil {
		return e
	}
	*c = WOLTarget(v)
	if !validWOLTarget(*c) {
		return fail("wol_invalid")
	}
	return nil
}
func (c *WOLFrontier) UnmarshalJSON(raw []byte) error {
	type plain WOLFrontier
	var v plain
	if e := wolExactDecode(raw, &v); e != nil {
		return e
	}
	*c = WOLFrontier(v)
	if !validWOLFrontier(*c) {
		return fail("wol_invalid")
	}
	return nil
}
func (c *WOLReview) UnmarshalJSON(raw []byte) error {
	type plain WOLReview
	var v plain
	if e := wolExactDecode(raw, &v); e != nil {
		return e
	}
	*c = WOLReview(v)
	return nil
}
func (c *WOLIntent) UnmarshalJSON(raw []byte) error {
	type plain WOLIntent
	var v plain
	if e := wolExactDecode(raw, &v); e != nil {
		return e
	}
	*c = WOLIntent(v)
	return nil
}
func (s *Spec) validateWOLJSON(raw []byte) error {
	var probe map[string]json.RawMessage
	if e := json.Unmarshal(raw, &probe); e != nil {
		return e
	}
	return s.validateWOLJSONFields(raw, probe)
}

func (s *Spec) validateWOLJSONFields(raw []byte, probe map[string]json.RawMessage) error {
	type plain Spec
	isWOL := false
	var kind string
	json.Unmarshal(probe["kind"], &kind)
	isWOL = kind == "wol" || s.Kind == "wol" || s.WOL != nil
	for k := range probe {
		if strings.EqualFold(k, "wol") {
			isWOL = true
		}
	}
	if !isWOL {
		// strictObject already decoded the legacy receiver. Preserve its omitted
		// fields and explicit nulls instead of decoding again into a zero value.
		return nil
	}
	if isWOL {
		keys := []string{"kind", "name", "enabled", "listen", "target", "wol"}
		if _, e := wolExactObject(raw, keys, []string{"kind", "name", "enabled", "wol"}); e != nil {
			return e
		}
		if kind != "wol" {
			return fail("wol_invalid")
		}
	}
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	*s = Spec(v)
	if isWOL {
		c, e := normalizeWOL(*s.WOL)
		if e != nil {
			return e
		}
		copy := *s
		copy.WOL = &c
		if e = validateWOL(copy); e != nil {
			return e
		}
	}
	return nil
}
func (j *Job) UnmarshalJSON(raw []byte) error {
	tags := readJobTagView(raw)
	if tags.has(jobTagDocker) {
		return decodeDockerJob(raw, j)
	}
	if tags.has(jobTagTerminal) {
		return decodeTerminalJob(raw, j)
	}
	if tags.has(jobTagFTP) {
		return decodeFTPJob(raw, j)
	}
	if tags.has(jobTagDLNA) {
		return decodeDLNAJob(raw, j)
	}
	type plain Job
	var probe map[string]json.RawMessage
	if e := json.Unmarshal(raw, &probe); e != nil {
		return e
	}
	var v plain
	if e := json.Unmarshal(raw, &v); e != nil {
		return e
	}
	if taggedCloudflareDNS(raw) {
		if e := validateCloudflareDNSJobJSON(raw, Job(v)); e != nil {
			return e
		}
	}
	if taggedMCP(raw) {
		if e := validateMCPJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if tags.has(jobTagDevice) {
		if e := validateDeviceJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if tags.has(jobTagCloudflaredPrepare) || tags.has(jobTagCloudflaredStart) || tags.has(jobTagCloudflaredStop) {
		if e := validateCloudflaredJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if taggedRcloneJob(raw) {
		if e := validateRcloneJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if tags.has(jobTagWebDAV) {
		if e := validateWebDAVInitializerJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	if tags.has(jobTagFiles) {
		if e := validateFileInitializationJobJSON(raw, Job(v)); e != nil {
			return e
		}
		*j = Job(v)
		return nil
	}
	// Match the decoded operation, including legacy encoding/json aliases,
	// before applying the closed WoL-only codec.
	var exactOperation string
	json.Unmarshal(probe["operation"], &exactOperation)
	isWOL := v.Operation == wolSendOperation || exactOperation == wolSendOperation
	for k := range probe {
		if strings.EqualFold(k, "wol") {
			isWOL = true
		}
	}
	if isWOL {
		keys := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "code", "version", "at", "wol"}
		required := []string{"operation", "service", "planId", "id", "actor", "digest", "status", "version", "at", "wol"}
		if _, e := wolExactObject(raw, keys, required); e != nil {
			return fail("wol_receipt_invalid")
		}
	}
	*j = Job(v)
	if isWOL && !validWOLJob(*j) {
		return fail("wol_receipt_invalid")
	}
	return nil
}
func stateHasWOL(s diskState) bool {
	for _, services := range stateFeatureServices(s) {
		for _, v := range services {
			if v.Kind == "wol" || v.WOL != nil {
				return true
			}
		}
	}
	for _, j := range s.Jobs {
		if j.Operation == wolSendOperation || j.Operation == "wol.configure" || j.WOL != nil {
			return true
		}
	}
	for _, a := range s.Audit {
		if a.Action == wolSendOperation || a.Action == "wol.configure" {
			return true
		}
	}
	return false
}
func validateWOLState(s diskState) error {
	if stateHasWOL(s) && s.Schema < wolFeatureSchema {
		return fail("feature_schema_invalid")
	}
	for _, services := range stateFeatureServices(s) {
		if e := validateWOLServices(services); e != nil {
			return e
		}
		for _, v := range services {
			if e := validateWOL(v); e != nil {
				return e
			}
		}
	}
	macs := map[string]bool{}
	for _, j := range s.Jobs {
		if !validWOLJob(j) {
			return fail("wol_receipt_invalid")
		}
		if j.WOL != nil {
			macs[j.WOL.Review.Target.Config.MAC] = true
		}
	}
	for mac := range macs {
		if e := validateWOLHistory(s.Jobs, mac); e != nil {
			return e
		}
	}
	return nil
}
func validateWOLServices(services []Spec) error {
	count := 0
	seen := map[string]bool{}
	for _, s := range services {
		if s.Kind == "wol" {
			count++
			if count > 32 {
				return fail("wol_limit")
			}
			if s.WOL != nil {
				if seen[s.WOL.MAC] {
					return fail("wol_duplicate_mac")
				}
				seen[s.WOL.MAC] = true
			}
		}
	}
	return nil
}
func (g *Gateway) wolOwnerLocked(p Principal) error {
	if e := g.authorizeLocked(p, false); e != nil {
		return e
	}
	if g.state.Identity == nil || p.IdentityEpoch == "" || p.Role != "owner" || p.Scoped {
		return fail("wol_owner_required")
	}
	return nil
}
func (g *Gateway) wolConfigurationRequiredLocked(s Spec) bool {
	if s.Kind == "wol" || s.WOL != nil {
		return true
	}
	for _, v := range g.state.Services {
		if v.Name == s.Name && (v.Kind == "wol" || v.WOL != nil) {
			return true
		}
	}
	return false
}
func (g *Gateway) wolConfigurationOwnerLocked(p Principal, s Spec) error {
	if g.wolConfigurationRequiredLocked(s) {
		return g.wolOwnerLocked(p)
	}
	return nil
}
func (g *Gateway) wolHistoricalOwnerLocked(p Principal, j Job) error {
	if j.Operation == "wol.configure" {
		return g.wolOwnerLocked(p)
	}
	for _, services := range stateFeatureServices(g.state) {
		for _, s := range services {
			if s.Kind == "wol" && s.Name == j.Service && digest(s) == j.Digest {
				return g.wolOwnerLocked(p)
			}
		}
	}
	return nil
}
