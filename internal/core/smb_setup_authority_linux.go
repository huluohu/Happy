//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
)

const (
	smbSetupAuthoritySize  = 32
	smbSetupMediaMarker    = ".happy-smb-media-id"
	smbSetupAuthorityFile  = "smb-setup-authority.key"
	smbSetupEnrollmentFile = "smb-setup-enrollment.v2"
	smbSetupEnrollment     = "happy-smb-enrollment-v2\n"
)

type smbSetupMediaWitness struct {
	pin  [sha256.Size]byte
	info os.FileInfo
}

func smbSetupMediaPin(pin string) ([sha256.Size]byte, bool) {
	var out [sha256.Size]byte
	if len(pin) != hex.EncodedLen(len(out)) {
		return out, false
	}
	n, err := hex.Decode(out[:], []byte(pin))
	return out, err == nil && n == len(out) && hex.EncodeToString(out[:]) == pin && out != [sha256.Size]byte{}
}

// The launcher supplies the SHA-256 of an independently provisioned marker.
// The held mount scopes marker custody; copied markers do not prove physical
// disk uniqueness. No setup code creates or exposes the media marker.
func (c *nativeSMBSetupCustody) readMediaWitness(pin [sha256.Size]byte) (os.FileInfo, bool) {
	id, err := dlnaMountID(c.media)
	if err != nil || id == 0 {
		return nil, false
	}
	d := heldSMBDirectory{context.Background(), c.media, id}
	info, err := d.stat(smbSetupMediaMarker)
	if err != nil || !info.Mode().IsRegular() || info.Size() != smbSetupAuthoritySize {
		return nil, false
	}
	raw, err := d.read(smbSetupMediaMarker, smbSetupAuthoritySize, info)
	defer clear(raw)
	return info, err == nil && len(raw) == smbSetupAuthoritySize && sha256.Sum256(raw) == pin
}

const (
	smbSavedLegacySchema    = 2
	smbSavedDedicatedSchema = 3
)

type nativeSMBWritableSelection struct {
	nativeSMBSetupSelection
	Owner smbSavedOwner `json:"owner"`
}

func (c *nativeSMBSetupCustody) selectionSeal(key []byte, schema int, owners ...smbSavedOwner) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	bad := fail("smb_setup_custody_unavailable")
	if len(key) != smbSetupAuthoritySize || !c.currentLocked() {
		return nil, bad
	}
	var domain string
	if (schema == smbSavedWritableSchema) != (c.workspace != nil) {
		return nil, bad
	}
	var ownerBytes []byte
	switch schema {
	case smbSavedLegacySchema:
		// Existing V2 receipts only authorized a single shared-transport
		// account. Its sealed byte format and behavior remain unchanged.
		if len(c.readers) != 0 || c.profile.DedicatedAccountTransports {
			return nil, bad
		}
		domain = "happy-native-smb-setup-selection-v2\x00"
	case smbSavedDedicatedSchema:
		domain = "happy-native-smb-setup-selection-v3\x00"
	case smbSavedWritableSchema:
		if len(owners) != 1 || owners[0].Actor == "" || owners[0].Epoch == "" {
			return nil, bad
		}
		domain = "happy-native-smb-setup-workspace-v4\x00"
		var err error
		ownerBytes, err = json.Marshal(owners[0])
		if err != nil {
			return nil, bad
		}
	default:
		return nil, bad
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(domain))
	mac.Write(c.startup.digest[:])
	mac.Write(c.marker.pin[:])
	var size [8]byte
	if schema == smbSavedDedicatedSchema || schema == smbSavedWritableSchema {
		// V3 commits the ordered full roster without emitting names,
		// locations, bytes or standalone credential fingerprints.
		binary.BigEndian.PutUint64(size[:], uint64(len(c.readers)+1))
		mac.Write(size[:])
	}
	accept := func(credential *smbSetupCredential) bool {
		raw, err := credential.heldBytes()
		defer clear(raw)
		if err != nil {
			return false
		}
		binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
		mac.Write(size[:])
		mac.Write(raw)
		return true
	}
	if !accept(c.credential) {
		c.revoked = true
		return nil, bad
	}
	for _, reader := range c.readers {
		if !accept(reader) {
			c.revoked = true
			return nil, bad
		}
	}
	if c.workspace != nil {
		mac.Write([]byte(c.workspace.fingerprint))
		binary.BigEndian.PutUint64(size[:], uint64(c.workspace.writers))
		mac.Write(size[:])
		binary.BigEndian.PutUint64(size[:], uint64(len(c.workspace.creds)))
		mac.Write(size[:])
		binary.BigEndian.PutUint64(size[:], uint64(len(ownerBytes)))
		mac.Write(size[:])
		mac.Write(ownerBytes)
		for _, credential := range c.workspace.creds {
			if !accept(credential) {
				c.revoked = true
				return nil, bad
			}
		}
	}
	if !c.currentLocked() {
		return nil, bad
	}
	sealed := nativeSMBSetupSelection{schema, hex.EncodeToString(mac.Sum(nil))}
	if schema == smbSavedWritableSchema {
		return json.Marshal(nativeSMBWritableSelection{sealed, owners[0]})
	}
	return json.Marshal(sealed)
}

type smbSetupDiskState struct {
	enrollment, key, selection []byte
}

func (s smbSetupDiskState) empty() bool {
	return s.enrollment == nil && s.key == nil && s.selection == nil
}
func (s smbSetupDiskState) matches(enrollment, key, selection []byte) bool {
	return bytes.Equal(s.enrollment, enrollment) && hmac.Equal(s.key, key) && bytes.Equal(s.selection, selection)
}
func (m *NativeSMBSetup) readSelection(dir *os.File) (smbSetupDiskState, bool) {
	bad := smbSetupDiskState{}
	d := heldSMBDirectory{context.Background(), dir, m.appMount}
	read := func(name string, limit int) ([]byte, error) {
		// Absence is not permission if a named but unsafe file exists.
		info, err := m.app.Lstat(name)
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		raw, err := d.read(name, limit, info)
		if err == nil && len(raw) == 0 {
			return nil, io.ErrUnexpectedEOF
		}
		return raw, err
	}
	var s smbSetupDiskState
	var err error
	if s.enrollment, err = read(smbSetupEnrollmentFile, len(smbSetupEnrollment)); err != nil {
		return bad, false
	}
	if s.key, err = read(smbSetupAuthorityFile, smbSetupAuthoritySize); err != nil {
		clear(s.key)
		return bad, false
	}
	if s.selection, err = read(nativeSMBSetupFile, 512); err != nil || !m.current() {
		clear(s.key)
		return bad, false
	}
	return s, true
}

func newSMBSetupAuthorityKey() []byte {
	key := make([]byte, smbSetupAuthoritySize)
	rand.Read(key) // Go crypto/rand either fills the buffer or terminates.
	return key
}
