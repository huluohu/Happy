package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/jsonbound"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"
)

func readLocalPrivateInput(path string, limit int) ([]byte, error) {
	root, e := openLocalPrivateInputRoot(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	defer root.Close()
	raw, e := localRead(root, filepath.Base(path), limit)
	if e != nil || raw == nil {
		clear(raw)
		return nil, fail("local_input_unavailable")
	}
	return raw, nil
}
func openLocalPrivateInputRoot(directory string) (*os.Root, error) {
	directory, e := filepath.Abs(directory)
	if e != nil {
		return nil, fail("local_input_unavailable")
	}
	info, e := os.Lstat(directory)
	uid, ok := uint64(0), false
	if e == nil {
		uid, ok = localOwner(info)
	}
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&os.ModeSymlink != 0 || !ok || uid != uint64(os.Geteuid()) {
		return nil, fail("local_input_unavailable")
	}
	if e = localCheckAncestry(directory, true); e != nil {
		return nil, e
	}
	canonical, e := filepath.EvalSymlinks(directory)
	if e != nil {
		return nil, fail("local_input_unavailable")
	}
	if e = localCheckAncestry(canonical, false); e != nil {
		return nil, e
	}
	root, e := os.OpenRoot(canonical)
	if e != nil {
		return nil, fail("local_input_unavailable")
	}
	actual, e := root.Stat(".")
	if e != nil || !os.SameFile(info, actual) {
		root.Close()
		return nil, fail("local_input_unavailable")
	}
	return root, nil
}

// Local lifecycle admission uses the same proven owner-private file boundary
// as its secret input. Normal login does not require this stronger local path.
func LoadLocalIdentityPolicy(path string) (*identity.PasswordPolicy, error) {
	raw, e := readLocalPrivateInput(path, 4<<20)
	if e != nil {
		return nil, fail("password_policy_unavailable")
	}
	defer clear(raw)
	return identity.ParsePasswordPolicy(raw)
}

func (c *LocalIdentity) PreviewFile(operation, path string) (LocalIdentityPlan, error) {
	if operation == "recover" || operation == "resume" {
		return LocalIdentityPlan{}, fail("local_recovery_authorization_required")
	}
	if operation != "initialize" {
		return LocalIdentityPlan{}, fail("local_operation_unavailable")
	}
	if c == nil || c.localIdentityData == nil || c.g == nil {
		return LocalIdentityPlan{}, fail("local_custody_closed")
	}
	c.g.mu.Lock()
	e := c.checkLocked()
	c.g.mu.Unlock()
	if e != nil {
		return LocalIdentityPlan{}, e
	}
	raw, e := readLocalPrivateInput(path, 8192)
	if e != nil {
		return LocalIdentityPlan{}, e
	}
	defer clear(raw)
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return LocalIdentityPlan{}, fail("local_input_invalid")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	token, e := d.Token()
	if e != nil || token != json.Delim('{') {
		return LocalIdentityPlan{}, fail("local_input_invalid")
	}
	allowed := map[string]bool{"username": true, "displayName": true, "newPassword": true, "confirmPassword": true}
	values := map[string]string{}
	for d.More() {
		token, e = d.Token()
		key, ok := token.(string)
		if e != nil || !ok || !allowed[key] {
			return LocalIdentityPlan{}, fail("local_input_invalid")
		}
		if _, seen := values[key]; seen {
			return LocalIdentityPlan{}, fail("local_input_invalid")
		}
		var value any
		if d.Decode(&value) != nil {
			return LocalIdentityPlan{}, fail("local_input_invalid")
		}
		text, ok := value.(string)
		if !ok {
			return LocalIdentityPlan{}, fail("local_input_invalid")
		}
		values[key] = text
	}
	if token, e = d.Token(); e != nil || token != json.Delim('}') {
		return LocalIdentityPlan{}, fail("local_input_invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF || len(values) != len(allowed) || values["newPassword"] != values["confirmPassword"] {
		return LocalIdentityPlan{}, fail("local_input_invalid")
	}
	// Strings have Go-managed lifetimes; removal is hygiene, not guaranteed
	// physical erasure. No input map is retained in controller/plan/receipt.
	defer clear(values)
	return c.Preview(LocalIdentityDraft{Operation: operation, Username: values["username"], DisplayName: values["displayName"]}, values["newPassword"])
}
