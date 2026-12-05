package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
)

func validMCPMetadata(m *MCPGrantAudit) bool {
	if m == nil || !validWOLHex(m.GrantID, 48) || len(m.Names) < 1 || len(m.Names) > 32 || m.Expires.IsZero() || m.Expires.Location().String() != "UTC" || m.ConfigVersion > configurationMaxVersion {
		return false
	}
	for i, n := range m.Names {
		if !namePattern.MatchString(n) || i > 0 && m.Names[i-1] >= n {
			return false
		}
	}
	return true
}
func (m *MCPGrantAudit) UnmarshalJSON(raw []byte) error {
	keys := []string{"grantId", "names", "expires", "configVersion"}
	values, e := wolExactObject(raw, keys, keys)
	if e != nil {
		return fail("mcp_audit_invalid")
	}
	for _, v := range values {
		if string(v) == "null" {
			return fail("mcp_audit_invalid")
		}
	}
	type plain MCPGrantAudit
	var p plain
	if json.Unmarshal(raw, &p) != nil || !validMCPMetadata((*MCPGrantAudit)(&p)) {
		return fail("mcp_audit_invalid")
	}
	*m = MCPGrantAudit(p)
	return nil
}
func taggedMCP(raw []byte) bool {
	var p map[string]json.RawMessage
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	for k, v := range p {
		if strings.EqualFold(k, "mcpGrant") {
			return true
		}
		if strings.EqualFold(k, "operation") || strings.EqualFold(k, "action") {
			var op string
			json.Unmarshal(v, &op)
			if mcpOperation(op) {
				return true
			}
		}
	}
	return false
}
func validateMCPJobJSON(raw []byte, j Job) error {
	if !mcpOperation(j.Operation) || !validMCPMetadata(j.MCPGrant) {
		return fail("mcp_audit_invalid")
	}
	keys := []string{"operation", "planId", "id", "actor", "digest", "status", "version", "at", "mcpGrant"}
	allowed := append(append([]string{}, keys...), "code")
	values, e := wolExactObject(raw, allowed, keys)
	if e != nil {
		return fail("mcp_audit_invalid")
	}
	for _, v := range values {
		if string(v) == "null" {
			return fail("mcp_audit_invalid")
		}
	}
	if !validWOLHex(j.ID, 48) || j.Actor == "" || !validWOLHex(j.Digest, 64) || j.At.IsZero() || j.Version > configurationMaxVersion || j.Version < j.MCPGrant.ConfigVersion || j.Operation == mcpGrantCreateOperation && j.Version != j.MCPGrant.ConfigVersion || j.Operation == mcpGrantCreateOperation && !validWOLHex(j.PlanID, 48) || j.Operation == mcpGrantRevokeOperation && j.PlanID != "" || j.Status != "succeeded" && j.Status != "unknown" || j.Status == "succeeded" && j.Code != "" || j.Status == "unknown" && j.Code != "persistence_uncertain" && j.Code != "interrupted" {
		return fail("mcp_audit_invalid")
	}
	return nil
}
func (a *Audit) UnmarshalJSON(raw []byte) error {
	type plain Audit
	var p plain
	if json.Unmarshal(raw, &p) != nil {
		return fail("audit_invalid")
	}
	if taggedCloudflareDNS(raw) {
		if e := validateCloudflareDNSAuditJSON(raw, Audit(p)); e != nil {
			return e
		}
	}
	if taggedMCP(raw) {
		keys := []string{"jobId", "actor", "action", "digest", "status", "at", "mcpGrant"}
		values, e := wolExactObject(raw, keys, keys)
		if e != nil || !mcpOperation(p.Action) || !validMCPMetadata(p.MCPGrant) {
			return fail("mcp_audit_invalid")
		}
		for _, v := range values {
			if string(v) == "null" {
				return fail("mcp_audit_invalid")
			}
		}
	}
	*a = Audit(p)
	return nil
}
func validateMCPGrantState(s diskState) error {
	jobs := map[string]Job{}
	for _, j := range s.Jobs {
		if j.MCPGrant == nil && !mcpOperation(j.Operation) {
			continue
		}
		if s.Schema < mcpGrantAuditSchema {
			return fail("mcp_audit_invalid")
		}
		raw, _ := json.Marshal(j)
		if validateMCPJobJSON(raw, j) != nil {
			return fail("mcp_audit_invalid")
		}
		if _, ok := jobs[j.ID]; ok {
			return fail("mcp_audit_invalid")
		}
		jobs[j.ID] = j
	}
	seen := map[string]bool{}
	for _, a := range s.Audit {
		if a.MCPGrant == nil && !mcpOperation(a.Action) {
			continue
		}
		j, ok := jobs[a.JobID]
		if !ok || seen[a.JobID] || s.Schema < mcpGrantAuditSchema || j.Actor != a.Actor || j.Operation != a.Action || j.Digest != a.Digest || j.Status != a.Status || !j.At.Equal(a.At) || !reflect.DeepEqual(j.MCPGrant, a.MCPGrant) {
			return fail("mcp_audit_invalid")
		}
		raw, _ := json.Marshal(a.MCPGrant)
		hash := sha256.Sum256(raw)
		if hex.EncodeToString(hash[:]) != a.Digest {
			return fail("mcp_audit_invalid")
		}
		seen[a.JobID] = true
	}
	if len(seen) != len(jobs) {
		return fail("mcp_audit_invalid")
	}
	return nil
}
