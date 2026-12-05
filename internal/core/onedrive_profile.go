package core

import (
	"net/url"
	"path/filepath"
	"strings"

	"happy.local/happy/internal/managementorigin"
	"happy.local/happy/internal/onedrive"
)

// LoadOneDriveProfile admits a single owner-provisioned directory and exact
// content host. No token is stored in this profile, logged, or backed up.
func LoadOneDriveProfile(path, data, origin string) (*onedrive.Connection, error) {
	bad := func() (*onedrive.Connection, error) { return nil, fail("onedrive_profile_invalid") }
	u, err := managementorigin.Parse(origin)
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return bad()
	}
	absData, err := filepath.Abs(data)
	if err != nil {
		return bad()
	}
	canonicalData, err := filepath.EvalSymlinks(absData)
	if err != nil {
		return bad()
	}
	canonicalPath, err := filepath.EvalSymlinks(path)
	if err != nil || canonicalPath != path {
		return bad()
	}
	for _, boundary := range []string{absData, canonicalData} {
		rel, err := filepath.Rel(boundary, canonicalPath)
		if err != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return bad()
		}
	}
	raw, err := readLocalPrivateInput(path, 16384)
	if err != nil {
		return bad()
	}
	defer clear(raw)
	var v struct {
		Version  int    `json:"version"`
		ClientID string `json:"clientId"`
		Secret   string `json:"clientSecret"`
		Drive    string `json:"driveId"`
		Folder   string `json:"folderId"`
		Download string `json:"downloadOrigin"`
	}
	fields := map[string]bool{"version": true, "clientId": true, "clientSecret": true, "driveId": true, "folderId": true, "downloadOrigin": true}
	if strictObject(raw, fields, &v) != nil || v.Version != 1 {
		return bad()
	}
	content, err := url.Parse(v.Download)
	if err != nil || content.Scheme != "https" || content.Port() != "" || !strings.HasSuffix(strings.ToLower(content.Hostname()), ".files.1drv.com") {
		return bad()
	}
	o, err := onedrive.NewPersonalOAuth(v.ClientID, v.Secret, u.String()+"/api/onedrive/oauth/callback")
	if err != nil {
		return bad()
	}
	c, err := onedrive.NewConnection(o, onedrive.Config{GraphBase: "https://graph.microsoft.com/v1.0", DownloadOrigin: v.Download, DriveID: v.Drive, FolderID: v.Folder})
	if err != nil {
		return bad()
	}
	return c, nil
}

// LoadOneDriveCreateProfile is an explicit second opt-in. Its journal is
// kept outside automatic data restores; never provision it from a browser.
func LoadOneDriveCreateProfile(base *onedrive.Connection, path, data, origin string) (*onedrive.UploadWorkflow, error) {
	bad := func() (*onedrive.UploadWorkflow, error) { return nil, fail("onedrive_create_profile_invalid") }
	u, e := managementorigin.Parse(origin)
	if e != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return bad()
	}
	dataDir, e := filepath.Abs(data)
	if e != nil {
		return bad()
	}
	dataDir, e = filepath.EvalSymlinks(dataDir)
	if e != nil {
		return bad()
	}
	outside := func(p string) bool {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return false
		}
		canonical, e := filepath.EvalSymlinks(p)
		if e != nil || canonical != p {
			return false
		}
		rel, e := filepath.Rel(dataDir, canonical)
		return e == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
	}
	if !outside(path) {
		return bad()
	}
	raw, e := readLocalPrivateInput(path, 16384)
	if e != nil {
		return bad()
	}
	defer clear(raw)
	var v struct {
		Version       int    `json:"version"`
		WriteClientID string `json:"writeClientId"`
		Secret        string `json:"writeClientSecret"`
		UploadOrigin  string `json:"uploadOrigin"`
		Journal       string `json:"journalDirectory"`
		PairAnchor    string `json:"pairJournalFingerprint"`
	}
	f := map[string]bool{"version": true, "writeClientId": true, "writeClientSecret": true, "uploadOrigin": true, "journalDirectory": true, "pairJournalFingerprint": true}
	if strictObject(raw, f, &v) != nil || v.Version != 1 || !outside(v.Journal) {
		return bad()
	}
	test, e := openLocalPrivateInputRoot(v.Journal)
	if e != nil {
		return bad()
	}
	if e = test.Close(); e != nil {
		return bad()
	}
	content, e := url.Parse(v.UploadOrigin)
	if e != nil || content.Scheme != "https" || content.Port() != "" || !strings.HasSuffix(strings.ToLower(content.Hostname()), ".up.1drv.com") {
		return bad()
	}
	w, e := onedrive.NewPersonalUploadWorkflow(base, v.WriteClientID, v.Secret, u.String()+"/api/onedrive/upload/oauth/callback", v.UploadOrigin, v.Journal)
	if e != nil {
		return bad()
	}
	if v.PairAnchor != "" && w.SetPairJournalAnchor(v.PairAnchor) != nil {
		return bad()
	}
	return w, nil
}
