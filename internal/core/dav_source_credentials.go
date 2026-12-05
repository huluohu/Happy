package core

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"happy.local/happy/internal/davsource"
)

// LoadDAVSourceCredentials accepts only an owner-private file separate from
// the data directory so native backup and restore cannot include the secret.
// The file independently pins the URL and trust root selected by the consumer.
func LoadDAVSourceCredentials(path, dataDir, endpoint string, ca *x509.Certificate) (*davsource.Credentials, error) {
	return LoadNativeDAVSourceCredentials(path, dataDir, endpoint, ca, false)
}

func LoadNativeDAVSourceCredentials(path, dataDir, endpoint string, ca *x509.Certificate, privateLAN bool, pinned ...string) (*davsource.Credentials, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || ca == nil {
		return nil, davsource.ErrInput
	}
	if dataDir != "" {
		base, e := filepath.EvalSymlinks(dataDir)
		if e != nil {
			return nil, davsource.ErrInput
		}
		base, e = filepath.Abs(base)
		if e != nil {
			return nil, davsource.ErrInput
		}
		parent, e := filepath.EvalSymlinks(filepath.Dir(path))
		if e != nil {
			return nil, davsource.ErrInput
		}
		relative, e := filepath.Rel(base, filepath.Join(parent, filepath.Base(path)))
		if e != nil || relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return nil, davsource.ErrInput
		}
	}
	raw, e := readLocalPrivateInput(path, 8192)
	if e != nil {
		return nil, davsource.ErrInput
	}
	defer clear(raw)
	return parseNativeDAVCredentials(raw, endpoint, ca, privateLAN, pinned...)
}

func parseNativeDAVCredentials(raw []byte, endpoint string, ca *x509.Certificate, privateLAN bool, pinned ...string) (*davsource.Credentials, error) {
	var cfg struct {
		Endpoint  string `json:"endpoint"`
		CASHA256  string `json:"caSHA256"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		PrivateIP string `json:"privateIP"`
	}
	if strictObject(raw, map[string]bool{"endpoint": true, "caSHA256": true, "username": true, "password": true, "privateIP": true}, &cfg) != nil ||
		cfg.Endpoint != endpoint || len(pinned) > 1 || (len(pinned) == 0 && cfg.PrivateIP != "") ||
		(len(pinned) == 1 && pinned[0] != cfg.PrivateIP) {
		return nil, davsource.ErrInput
	}
	sum := sha256.Sum256(ca.Raw)
	if cfg.CASHA256 != hex.EncodeToString(sum[:]) {
		return nil, davsource.ErrInput
	}
	return davsource.NewNativeCredentials(endpoint, cfg.Username, cfg.Password, ca, privateLAN, pinned...)
}

// NativeDAVCredentialDirectory keeps owner-provisioned secret slots separate
// from the registry, its backups, and every management JSON response.
type NativeDAVCredentialDirectory struct{ path, data string }

func OpenNativeDAVCredentialDirectory(path, dataDir string) (*NativeDAVCredentialDirectory, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || dataDir == "" {
		return nil, davsource.ErrInput
	}
	d := &NativeDAVCredentialDirectory{path: path, data: dataDir}
	root, e := d.open()
	if e != nil {
		return nil, e
	}
	root.Close()
	return d, nil
}

func (d *NativeDAVCredentialDirectory) open() (*os.Root, error) {
	data, e := filepath.Abs(d.data)
	if e != nil {
		return nil, davsource.ErrInput
	}
	data, e = filepath.EvalSymlinks(data)
	if e != nil {
		return nil, davsource.ErrInput
	}
	cabinet, e := filepath.EvalSymlinks(d.path)
	if e != nil {
		return nil, davsource.ErrInput
	}
	rel, e := filepath.Rel(data, cabinet)
	if e != nil || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return nil, davsource.ErrInput
	}
	root, e := openLocalPrivateInputRoot(d.path)
	if e != nil {
		return nil, davsource.ErrInput
	}
	return root, nil
}

func (d *NativeDAVCredentialDirectory) Load(selected NativeDAVSelection) (*davsource.Credentials, error) {
	if selected.Version != 1 {
		return nil, davsource.ErrInput
	}
	ca, e := x509.ParseCertificate(selected.CA)
	if e != nil || davsource.ValidateNative(selected.Collection, ca, "", selected.PrivateLAN, selected.PrivateIP) != nil {
		return nil, davsource.ErrInput
	}
	canonical, e := json.Marshal(selected)
	if e != nil || len(canonical) > NativeDAVRegistrationMax {
		return nil, davsource.ErrInput
	}
	id := nativeDAVSourceID(canonical)
	root, e := d.open()
	if e != nil {
		return nil, e
	}
	defer root.Close()
	raw, e := localRead(root, id+".json", 8192)
	if e != nil {
		return nil, davsource.ErrInput
	}
	if raw == nil {
		return nil, nil
	}
	defer clear(raw)
	return parseNativeDAVCredentials(raw, selected.Collection, ca, selected.PrivateLAN, selected.PrivateIP)
}
