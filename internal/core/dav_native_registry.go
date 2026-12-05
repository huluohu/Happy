package core

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"

	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/filebrowser"
)

const NativeDAVRegistrationFilename = "files-dav-source-v1.json"
const NativeDAVRegistrationMax = 48 << 10

var ErrNativeDAVRegistered = errors.New("dav_source_already_registered")

type NativeDAVSelection struct {
	Version    int    `json:"version"`
	Collection string `json:"collection"`
	CA         []byte `json:"ca_der"`
	PrivateLAN bool   `json:"private_lan,omitempty"`
	PrivateIP  string `json:"private_ip,omitempty"`
}

type NativeDAVRegistry struct {
	data, managementPort string
}

func OpenNativeDAVRegistry(data, managementPort string) (*NativeDAVRegistry, error) {
	root, e := openLocalPrivateInputRoot(data)
	if e != nil {
		return nil, davsource.ErrInput
	}
	root.Close()
	return &NativeDAVRegistry{data: data, managementPort: managementPort}, nil
}

func (r *NativeDAVRegistry) PreparePEM(collection string, caPEM []byte, privateLAN bool, pinned ...string) (NativeDAVSelection, error) {
	chain, e := parsePublicCertificates(caPEM)
	if e != nil || len(chain) != 1 {
		return NativeDAVSelection{}, davsource.ErrInput
	}
	return r.Prepare(collection, chain[0], privateLAN, pinned...)
}

func (r *NativeDAVRegistry) Prepare(collection string, ca *x509.Certificate, privateLAN bool, pinned ...string) (NativeDAVSelection, error) {
	if r == nil || davsource.ValidateNative(collection, ca, r.managementPort, privateLAN, pinned...) != nil {
		return NativeDAVSelection{}, davsource.ErrInput
	}
	selected := NativeDAVSelection{Version: 1, Collection: collection, CA: bytes.Clone(ca.Raw), PrivateLAN: privateLAN}
	if len(pinned) == 1 {
		selected.PrivateIP = pinned[0]
	}
	if _, e := r.validatedBytes(selected); e != nil {
		return NativeDAVSelection{}, e
	}
	return selected, nil
}

func (r *NativeDAVRegistry) validatedBytes(selected NativeDAVSelection) ([]byte, error) {
	ca, e := x509.ParseCertificate(selected.CA)
	if e != nil || selected.Version != 1 || davsource.ValidateNative(selected.Collection, ca, r.managementPort, selected.PrivateLAN, selected.PrivateIP) != nil {
		return nil, davsource.ErrInput
	}
	raw, e := json.Marshal(selected)
	if e != nil || len(raw) > NativeDAVRegistrationMax {
		return nil, davsource.ErrInput
	}
	return raw, nil
}

func (r *NativeDAVRegistry) Load() (*NativeDAVSelection, error) {
	inventory, _, e := r.Catalog()
	if e != nil {
		return nil, e
	}
	selected, ok := inventory.Source(inventory.Active)
	if !ok {
		return nil, nil
	}
	return &selected, nil
}

func (r *NativeDAVRegistry) Publish(selected NativeDAVSelection) error {
	body, e := r.validatedBytes(selected)
	if e != nil {
		return e
	}
	root, e := openLocalPrivateInputRoot(r.data)
	if e != nil {
		return davsource.ErrInput
	}
	defer root.Close()
	stage := ".files-dav-source-" + rand.Text()
	writeErr := errors.New("dav_source_registration_write")
	f, e := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return writeErr
	}
	defer root.Remove(stage)
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !localPrivateFile(f, info) {
		return writeErr
	}
	n, e := f.Write(body)
	if e != nil || n != len(body) || f.Sync() != nil || f.Close() != nil {
		return writeErr
	}
	dir, e := root.Open(".")
	if e != nil {
		return writeErr
	}
	defer dir.Close()
	if e = root.Link(stage, NativeDAVRegistrationFilename); errors.Is(e, os.ErrExist) {
		return ErrNativeDAVRegistered
	} else if e != nil {
		return writeErr
	}
	if root.Remove(stage) != nil || dir.Sync() != nil {
		return errors.New("dav_source_registration_durability_unconfirmed")
	}
	return nil
}

// AdmitNativeDAVSetup binds the offline local registry publication to its
// current owner session. Registration does not initialize the optional
// local private-files root. Never run network or HTTP callbacks here.
func (g *Gateway) AdmitNativeDAVSetup(access filebrowser.Access, publish func() error) error {
	owned, ok := access.(*fileAccess)
	if !ok || owned.gateway != g || publish == nil || owned.ctx.Err() != nil {
		return fileError("files_forbidden")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !owned.validLocked() || owned.failed || owned.moduleBlocked {
		return fileError("files_forbidden")
	}
	return publish()
}
