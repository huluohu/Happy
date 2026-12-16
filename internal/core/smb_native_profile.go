package core

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// NativeSMBProfile is read only at startup. Paths are private configuration
// and must not be returned by the management endpoint.
type NativeSMBProfile struct {
	DedicatedAccountTransports bool                          `json:"dedicatedAccountTransports,omitempty"`
	SuspendedAccounts          []string                      `json:"suspendedAccounts,omitempty"`
	Version                    int                           `json:"version"`
	Directory                  string                        `json:"directory"`
	CredentialFile             string                        `json:"credentialFile"`
	Port                       int                           `json:"port"`
	AdditionalShares           []NativeSMBShare              `json:"additionalShares,omitempty"`
	ReaderCredentialFiles      []string                      `json:"readerCredentialFiles,omitempty"`
	PrivateLAN                 *NativeSMBPrivateLAN          `json:"privateLAN,omitempty"`
	PersistentWorkspace        *NativeSMBPersistentWorkspace `json:"persistentWorkspace,omitempty"`
}

// NativeSMBPrivateLAN is one explicit listening address and one socket peer;
// it is not a trust decision about a user, a network, or a NAT origin.
type NativeSMBPrivateLAN struct {
	Address string `json:"address"`
	Client  string `json:"client"`
}

func (p NativeSMBPrivateLAN) Endpoints() (netip.Addr, netip.Addr, bool) {
	address, ae := netip.ParseAddr(p.Address)
	client, ce := netip.ParseAddr(p.Client)
	valid := ae == nil && ce == nil && privateIPv4(address) && privateIPv4(client) &&
		address.String() == p.Address && client.String() == p.Client && address != client
	return address, client, valid
}

func (p *NativeSMBPrivateLAN) UnmarshalJSON(raw []byte) error {
	type plain NativeSMBPrivateLAN
	var candidate plain
	fields := []string{"address", "client"}
	if _, err := wolExactObject(raw, fields, fields); err != nil || json.Unmarshal(raw, &candidate) != nil {
		return fail("smb_native_profile_invalid")
	}
	q := NativeSMBPrivateLAN(candidate)
	if _, _, valid := q.Endpoints(); !valid {
		return fail("smb_native_profile_invalid")
	}
	*p = q
	return nil
}

type NativeSMBShare struct {
	Name                  string   `json:"name"`
	Directory             string   `json:"directory"`
	CredentialFile        string   `json:"credentialFile,omitempty"`
	ReaderCredentialFiles []string `json:"readerCredentialFiles,omitempty"`
}

func (s *NativeSMBShare) UnmarshalJSON(raw []byte) error {
	type plain NativeSMBShare
	var next plain
	keys := []string{"name", "directory"}
	fields, err := wolExactObject(raw, []string{"name", "directory", "credentialFile", "readerCredentialFiles"}, keys)
	if err != nil || json.Unmarshal(raw, &next) != nil || !ValidNativeSMBAdditionalName(next.Name) ||
		fields["credentialFile"] != nil && next.CredentialFile == "" ||
		fields["readerCredentialFiles"] != nil && (len(next.ReaderCredentialFiles) < 1 || len(next.ReaderCredentialFiles) > NativeSMBReaderLimit) {
		return fail("smb_native_profile_invalid")
	}
	*s = NativeSMBShare(next)
	return nil
}

// NativeSMBPersistentWorkspace is a separate, operator-owned data directory,
// never an arbitrary snapshot folder opened for write.
type NativeSMBPersistentWorkspace struct {
	Name                            string   `json:"name"`
	Directory                       string   `json:"directory"`
	WriterCredentialFile            string   `json:"writerCredentialFile"`
	ReaderCredentialFiles           []string `json:"readerCredentialFiles"`
	Backend                         string   `json:"backend,omitempty"`
	AdditionalWriterCredentialFiles []string `json:"additionalWriterCredentialFiles,omitempty"`
	PrivateLANWritable              bool     `json:"privateLANWritable,omitempty"`
}

func (w *NativeSMBPersistentWorkspace) UnmarshalJSON(raw []byte) error {
	type plain NativeSMBPersistentWorkspace
	var next plain
	fields := []string{"name", "directory", "writerCredentialFile", "readerCredentialFiles"}
	allowed := append(append([]string{}, fields...), "backend", "additionalWriterCredentialFiles", "privateLANWritable")
	keys, e := wolExactObject(raw, allowed, fields)
	if e != nil || json.Unmarshal(raw, &next) != nil || !ValidNativeSMBAdditionalName(next.Name) ||
		len(next.ReaderCredentialFiles) < 1 || len(next.ReaderCredentialFiles) > NativeSMBReaderLimit ||
		keys["backend"] != nil && next.Backend != "directory" ||
		keys["privateLANWritable"] != nil && (!next.PrivateLANWritable || next.Backend != "directory") ||
		keys["additionalWriterCredentialFiles"] != nil && (next.Backend != "directory" || len(next.AdditionalWriterCredentialFiles) < 1 || len(next.AdditionalWriterCredentialFiles) > 2) {
		return fail("smb_native_profile_invalid")
	}
	*w = NativeSMBPersistentWorkspace(next)
	return nil
}

// AdmitsTransport keeps the default workspace local. Native disk mode can
// use the single-peer encrypted LAN transport only on explicit opt-in.
func (w NativeSMBPersistentWorkspace) AdmitsTransport(lan *NativeSMBPrivateLAN) bool {
	if lan == nil {
		return !w.PrivateLANWritable
	}
	_, _, ok := lan.Endpoints()
	return ok && w.Backend == "directory" && w.PrivateLANWritable
}

const NativeSMBReaderLimit = 2

var smbNativeShareName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,23}$`)

func ValidNativeSMBAdditionalName(name string) bool {
	switch name {
	case "happy", "ipc", "admin", "print":
		return false
	}
	return smbNativeShareName.MatchString(name)
}

type NativeSMBStatus struct {
	SavedWritableWorkspace bool `json:"savedWritableWorkspace,omitempty"`
	// Source marker only; the owner capability remains separate.
	SavedDedicatedLoopback     bool     `json:"savedDedicatedLoopback,omitempty"`
	DedicatedAccountTransports bool     `json:"dedicatedAccountTransports,omitempty"`
	Enabled                    bool     `json:"enabled"`
	Listening                  bool     `json:"listening"`
	Address                    string   `json:"address,omitempty"`
	Share                      string   `json:"share,omitempty"`
	AdditionalShares           []string `json:"additionalShares,omitempty"`
	WritableWorkspace          string   `json:"writableWorkspace,omitempty"`
	ReadOnly                   bool     `json:"readOnly"`
	SigningRequired            bool     `json:"signingRequired"`
	EncryptionRequired         bool     `json:"encryptionRequired,omitempty"`
	RevocationAffectedAccounts int      `json:"revocationAffectedAccounts,omitempty"`
}

func LoadNativeSMBProfile(path, data, managementPort string) (NativeSMBProfile, error) {
	failProfile := func() (NativeSMBProfile, error) {
		return NativeSMBProfile{}, fail("smb_native_profile_invalid")
	}
	if runtime.GOOS != "linux" || !smbPreviewPath.MatchString(path) || filepath.Clean(path) != path {
		return failProfile()
	}
	raw, e := readLocalPrivateInput(path, 4096)
	if e != nil {
		return failProfile()
	}
	defer clear(raw)
	return decodeNativeSMBProfile(raw, path, data, managementPort)
}

func decodeNativeSMBProfile(raw []byte, path, data, managementPort string) (NativeSMBProfile, error) {
	failProfile := func() (NativeSMBProfile, error) { return NativeSMBProfile{}, fail("smb_native_profile_invalid") }
	var profile NativeSMBProfile
	var rawFields map[string]json.RawMessage
	if strictObject(raw, map[string]bool{"version": true, "dedicatedAccountTransports": true, "suspendedAccounts": true, "directory": true, "credentialFile": true, "port": true, "additionalShares": true, "readerCredentialFiles": true, "privateLAN": true, "persistentWorkspace": true}, &profile) != nil || json.Unmarshal(raw, &rawFields) != nil ||
		(rawFields["additionalShares"] != nil && (len(profile.AdditionalShares) == 0 || len(profile.AdditionalShares) > 3)) ||
		(rawFields["readerCredentialFiles"] != nil && (len(profile.ReaderCredentialFiles) == 0 || len(profile.ReaderCredentialFiles) > NativeSMBReaderLimit)) ||
		(rawFields["privateLAN"] != nil && profile.PrivateLAN == nil) ||
		(rawFields["persistentWorkspace"] != nil && (profile.PersistentWorkspace == nil || !profile.PersistentWorkspace.AdmitsTransport(profile.PrivateLAN))) ||
		(rawFields["dedicatedAccountTransports"] != nil && !profile.DedicatedAccountTransports) ||
		(profile.Version == 1 && rawFields["suspendedAccounts"] != nil) ||
		!validNativeSMBSuspension(profile.Version, profile.SuspendedAccounts) || profile.Port < 1024 || profile.Port > 65535 || strconv.Itoa(profile.Port) == managementPort ||
		!smbPreviewPath.MatchString(profile.Directory) || !smbPreviewPath.MatchString(profile.CredentialFile) ||
		filepath.Clean(profile.Directory) != profile.Directory || filepath.Clean(profile.CredentialFile) != profile.CredentialFile {
		return failProfile()
	}
	resolve := func(v string) string {
		p, e := filepath.Abs(v)
		if e != nil {
			return ""
		}
		p, e = filepath.EvalSymlinks(p)
		if e != nil {
			return ""
		}
		return p
	}
	data, source, settings, key := resolve(data), resolve(profile.Directory), resolve(path), resolve(profile.CredentialFile)
	if data == "" || settings == "" || key == "" || withinSMBPath(settings, data) || withinSMBPath(key, data) {
		return failProfile()
	}
	credentials := map[string]bool{key: true}
	addCredential := func(p string) bool {
		exact := resolve(p)
		if !smbPreviewPath.MatchString(p) || filepath.Clean(p) != p || exact == "" ||
			exact == settings || withinSMBPath(exact, data) || credentials[exact] {
			return false
		}
		credentials[exact] = true
		return true
	}
	for _, reader := range profile.ReaderCredentialFiles {
		if !addCredential(reader) {
			return failProfile()
		}
	}
	for _, share := range profile.AdditionalShares {
		if share.CredentialFile != "" && !addCredential(share.CredentialFile) {
			return failProfile()
		}
		for _, reader := range share.ReaderCredentialFiles {
			if !addCredential(reader) {
				return failProfile()
			}
		}
	}
	if workspace := profile.PersistentWorkspace; workspace != nil {
		if !addCredential(workspace.WriterCredentialFile) {
			return failProfile()
		}
		for _, credential := range append(append([]string(nil), workspace.ReaderCredentialFiles...), workspace.AdditionalWriterCredentialFiles...) {
			if !addCredential(credential) {
				return failProfile()
			}
		}
	}
	safeSource := func(source string) bool {
		if source == "" || source == string(filepath.Separator) ||
			withinSMBPath(source, data) || withinSMBPath(data, source) || withinSMBPath(settings, source) {
			return false
		}
		for key := range credentials {
			if withinSMBPath(key, source) {
				return false
			}
		}
		return true
	}
	if !safeSource(source) {
		return failProfile()
	}
	sources := []string{source}
	names := make(map[string]bool, len(profile.AdditionalShares))
	for _, share := range profile.AdditionalShares {
		if !ValidNativeSMBAdditionalName(share.Name) || names[share.Name] ||
			!smbPreviewPath.MatchString(share.Directory) || filepath.Clean(share.Directory) != share.Directory {
			return failProfile()
		}
		resolved := resolve(share.Directory)
		if !safeSource(resolved) {
			return failProfile()
		}
		for _, existing := range sources {
			if withinSMBPath(resolved, existing) || withinSMBPath(existing, resolved) {
				return failProfile()
			}
		}
		names[share.Name] = true
		sources = append(sources, resolved)
	}
	if workspace := profile.PersistentWorkspace; workspace != nil {
		root := resolve(workspace.Directory)
		if names[workspace.Name] || root != workspace.Directory ||
			!smbPreviewPath.MatchString(workspace.Directory) || !safeSource(root) {
			return failProfile()
		}
		for _, existing := range sources {
			if withinSMBPath(root, existing) || withinSMBPath(existing, root) {
				return failProfile()
			}
		}
	}
	return profile, nil
}

func withinSMBPath(child, parent string) bool {
	rel, e := filepath.Rel(parent, child)
	return e != nil || rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
