package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var smbLocalPassword = regexp.MustCompile(`^[a-zA-Z0-9_-]{32,128}$`)
var smbLocalFilename = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

const smbLocalSnapshotLimit = 4 << 20

// ReadSMBLocalSnapshot selects one private file, never a directory or symlink.
// It is independent of Happy account secrets and of the Samba preview.
func ReadSMBLocalSnapshot(source, credential string) (name string, content []byte, username string, password string, err error) {
	bad := func() (string, []byte, string, string, error) {
		return "", nil, "", "", fail("smb_local_input_unavailable")
	}
	for _, path := range []string{source, credential} {
		if !smbPreviewPath.MatchString(path) || filepath.Clean(path) != path {
			return bad()
		}
		if canonical, e := filepath.EvalSymlinks(path); e != nil || canonical != path {
			return bad()
		}
	}
	name = filepath.Base(source)
	if filepath.Dir(source) == filepath.Dir(credential) || !smbLocalFilename.MatchString(name) || strings.HasSuffix(name, ".") {
		return bad()
	}
	user, secret, e := readSMBLocalCredential(credential)
	if e != nil {
		return bad()
	}
	payload, e := readLocalPrivateInput(source, smbLocalSnapshotLimit)
	if e != nil {
		return bad()
	}
	return name, payload, user, secret, nil
}

// ReadSMBLocalReader is the private credential loader for an already scoped
// named share. Native profile admission remains responsible for source and
// management-directory separation. No paths or credentials enter public status.
func ReadSMBLocalReader(credential string) (string, string, error) {
	if !smbPreviewPath.MatchString(credential) || filepath.Clean(credential) != credential {
		return "", "", fail("smb_local_input_unavailable")
	}
	if canonical, err := filepath.EvalSymlinks(credential); err != nil || canonical != credential {
		return "", "", fail("smb_local_input_unavailable")
	}
	return readSMBLocalCredential(credential)
}

func readSMBLocalCredential(credential string) (string, string, error) {
	raw, e := readLocalPrivateInput(credential, 512)
	if e != nil {
		return "", "", fail("smb_local_input_unavailable")
	}
	defer clear(raw)
	return decodeSMBLocalCredential(raw)
}

func decodeSMBLocalCredential(raw []byte) (string, string, error) {
	var auth struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	fields := []string{"username", "password"}
	if _, e := wolExactObject(raw, fields, fields); e != nil {
		return "", "", fail("smb_local_input_unavailable")
	}
	if json.Unmarshal(raw, &auth) != nil || !ValidNativeSMBAccount(auth.Username) || !smbLocalPassword.MatchString(auth.Password) {
		return "", "", fail("smb_local_input_unavailable")
	}
	return auth.Username, auth.Password, nil
}

// OpenSMBPrivateWorkbench opens a dedicated owner-only state directory.
// The caller must hold an exclusive lock and validate the directory contents
// before introducing any state. Paths are never supplied by SMB clients.
func OpenSMBPrivateWorkbench(directory string) (*os.Root, error) {
	if !smbPreviewPath.MatchString(directory) || filepath.Clean(directory) != directory {
		return nil, fail("smb_workbench_unavailable")
	}
	if canonical, err := filepath.EvalSymlinks(directory); err != nil || canonical != directory {
		return nil, fail("smb_workbench_unavailable")
	}
	return openLocalPrivateInputRoot(directory)
}

// ReadSMBWorkbenchImportFile reads one exact owner-private regular file, under
// an owner-private parent. The caller separately checks snapshot separation
// and the expected digest before publishing the bytes.
func ReadSMBWorkbenchImportFile(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || limit < 0 || limit > 1<<20 {
		return nil, fail("smb_workbench_input_unavailable")
	}
	parent := filepath.Dir(path)
	if canonical, err := filepath.EvalSymlinks(parent); err != nil || canonical != parent {
		return nil, fail("smb_workbench_input_unavailable")
	}
	return readLocalPrivateInput(path, limit)
}
