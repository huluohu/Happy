package server

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/davsource"
	"happy.local/happy/internal/filebrowser"
)

const davRegistryPath = davFilesListPath + "/registry"
const davRegistryPreviewPath = davRegistryPath + "/preview"
const davRegistryCommitPath = davRegistryPath + "/commit"

type davRegistryIdentity struct {
	owner, epoch, session string
	version               uint64
}

type davRegistrationIntent struct {
	id       string
	selected core.NativeDAVSelection
	identity davRegistryIdentity
	expires  time.Time
}

type davRegistryView struct {
	Configured bool   `json:"configured"`
	Collection string `json:"collection,omitempty"`
	CASHA256   string `json:"caSha256,omitempty"`
	PrivateLAN bool   `json:"privateLan"`
	PrivateIP  string `json:"privateIP,omitempty"`
	ID         string `json:"id,omitempty"`
	Expires    string `json:"expires,omitempty"`
}

func davRegistryResult(collection string, ca []byte, privateLAN bool, privateIP string) davRegistryView {
	digest := sha256.Sum256(ca)
	return davRegistryView{Configured: true, Collection: collection, CASHA256: hex.EncodeToString(digest[:]), PrivateLAN: privateLAN, PrivateIP: privateIP}
}

func (s *Server) ConfigureDAVCredentialDirectory(dir *core.NativeDAVCredentialDirectory) error {
	if dir == nil || !s.requireTLS {
		return davsource.ErrInput
	}
	s.davCredentialDirectory = dir
	return nil
}

func (s *Server) ConfigureDAVRegistry(registration *core.NativeDAVRegistry) error {
	if registration == nil || !s.requireTLS {
		return davsource.ErrInput
	}
	inventory, _, err := registration.Catalog()
	if err != nil {
		return err
	}
	current := s.davFiles.Load()
	if selected, ok := inventory.Source(inventory.Active); ok {
		ca, err := x509.ParseCertificate(selected.CA)
		if err != nil {
			return err
		}
		var cred *davsource.Credentials
		if current != nil {
			if current.endpoint != selected.Collection || current.privateLAN != selected.PrivateLAN || current.privateIP != selected.PrivateIP || !bytes.Equal(current.ca.Raw, selected.CA) {
				return davsource.ErrInput
			}
			cred = current.credentials
		}
		s.installDAVFiles(makeDAVFilesSource(inventory.Active, selected.Collection, ca, cred, selected.PrivateLAN, selected.PrivateIP))
	} else if current != nil {
		return davsource.ErrInput
	}
	s.davRegistry = registration
	return nil
}

func (s *Server) serveDAVRegistry(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	access, err := s.fileAccess(r)
	if err != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	defer access.Close()
	if access.Check() != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	if s.davRegistry == nil {
		fileServerProblem(w, 404, "dav_registry_not_enabled")
		return
	}
	switch r.URL.Path {
	case davCatalogPath, davCatalogPath + "/preview", davCatalogPath + "/commit", davCatalogPath + "/cancel":
		s.serveDAVCatalog(w, r, access)
	case davRegistryPath:
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			fileServerProblem(w, 405, "files_method")
			return
		}
		s.davRegistryStatus(w)
	case davRegistryPreviewPath, davRegistryCommitPath:
		if r.Method != "POST" {
			fileServerProblem(w, 405, "files_method")
			return
		}
		if r.URL.Path == davRegistryPreviewPath {
			s.previewDAVRegistration(w, r, access)
		} else {
			s.commitDAVRegistration(w, r, access)
		}
	}
}

func davAccessIdentity(a filebrowser.Access) davRegistryIdentity {
	return davRegistryIdentity{a.OwnerID(), a.IdentityEpoch(), a.SessionBinding(), a.IdentityVersion()}
}

func (s *Server) davRegistryStatus(w http.ResponseWriter) {
	s.davRegistryMu.Lock()
	defer s.davRegistryMu.Unlock()
	if s.davRegistryUncertain {
		fileServerProblem(w, 503, "dav_registry_unconfirmed")
		return
	}
	if source := s.davFiles.Load(); source != nil {
		fileServerJSON(w, 200, davRegistryResult(source.endpoint, source.ca.Raw, source.privateLAN, source.privateIP))
		return
	}
	fileServerJSON(w, 200, davRegistryView{})
}

func decodeDAVObject(w http.ResponseWriter, r *http.Request, destination any, limit int64, fields map[string]bool) bool {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		fileServerProblem(w, 415, "content_type")
		return false
	}
	if !readDAVObject(http.MaxBytesReader(w, r.Body, limit), destination, fields) {
		fileServerProblem(w, 400, "dav_source_input")
		return false
	}
	return true
}

func readDAVObject(input io.Reader, destination any, fields map[string]bool) bool {
	d := json.NewDecoder(input)
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return false
	}
	values := map[string]json.RawMessage{}
	for d.More() {
		name, e := d.Token()
		field, good := name.(string)
		if e != nil || !good || !fields[field] || values[field] != nil {
			return false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return false
		}
		values[field] = value
	}
	last, e := d.Token()
	var extra any
	if e != nil || last != json.Delim('}') || d.Decode(&extra) != io.EOF {
		return false
	}
	canonical, e := json.Marshal(values)
	if e != nil || json.Unmarshal(canonical, destination) != nil {
		return false
	}
	return true
}

func (s *Server) previewDAVRegistration(w http.ResponseWriter, r *http.Request, access filebrowser.Access) {
	var in struct {
		Collection string `json:"collection"`
		CAPEM      string `json:"caPEM"`
		PrivateLAN bool   `json:"privateLan"`
		PrivateIP  string `json:"privateIP,omitempty"`
	}
	if !decodeDAVObject(w, r, &in, 48<<10, map[string]bool{"collection": true, "caPEM": true, "privateLan": true, "privateIP": true}) {
		return
	}
	selected, e := s.davRegistry.PreparePEM(in.Collection, []byte(in.CAPEM), in.PrivateLAN, in.PrivateIP)
	if e != nil {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	s.davRegistryMu.Lock()
	defer s.davRegistryMu.Unlock()
	if r.Context().Err() != nil || access.Check() != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	if s.davRegistryUncertain {
		fileServerProblem(w, 503, "dav_registry_unconfirmed")
		return
	}
	if s.davFiles.Load() != nil {
		fileServerProblem(w, 409, "dav_source_already_registered")
		return
	}
	id := core.NewID()
	s.davRegistryIntent = &davRegistrationIntent{id: id, selected: selected, identity: davAccessIdentity(access), expires: time.Now().Add(2 * time.Minute)}
	out := davRegistryResult(selected.Collection, selected.CA, selected.PrivateLAN, selected.PrivateIP)
	out.ID = id
	out.Expires = s.davRegistryIntent.expires.UTC().Format(time.RFC3339Nano)
	out.Configured = false
	fileServerJSON(w, 200, out)
}

func (s *Server) commitDAVRegistration(w http.ResponseWriter, r *http.Request, access filebrowser.Access) {
	var in struct {
		PlanID  string `json:"planId"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeDAVObject(w, r, &in, 1024, map[string]bool{"planId": true, "confirm": true}) {
		return
	}
	if !in.Confirm || in.PlanID == "" {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	s.davRegistryMu.Lock()
	defer s.davRegistryMu.Unlock()
	if s.davRegistryUncertain {
		fileServerProblem(w, 503, "dav_registry_unconfirmed")
		return
	}
	draft := s.davRegistryIntent
	if s.davFiles.Load() != nil || draft == nil || draft.id != in.PlanID || draft.identity != davAccessIdentity(access) || !time.Now().Before(draft.expires) {
		fileServerProblem(w, 409, "dav_registry_plan_stale")
		return
	}
	if r.Context().Err() != nil {
		fileServerProblem(w, 403, "files_forbidden")
		return
	}
	ca, e := x509.ParseCertificate(draft.selected.CA)
	if e != nil {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	var credentials *davsource.Credentials
	if s.davCredentialDirectory != nil {
		credentials, e = s.davCredentialDirectory.Load(draft.selected)
		if e != nil {
			fileServerProblem(w, 409, "dav_catalog_credentials")
			return
		}
	}
	sourceID, e := s.davRegistry.SourceID(draft.selected)
	if e != nil {
		fileServerProblem(w, 400, "dav_source_input")
		return
	}
	s.davRegistryIntent = nil
	err := s.gateway.AdmitNativeDAVSetup(access, func() error {
		if r.Context().Err() != nil {
			return &filebrowser.Error{Code: "files_forbidden"}
		}
		if e := s.davRegistry.Publish(draft.selected); e != nil {
			return e
		}
		s.installDAVFiles(makeDAVFilesSource(sourceID, draft.selected.Collection, ca, credentials, draft.selected.PrivateLAN, draft.selected.PrivateIP))
		return nil
	})
	if err != nil {
		var denied *filebrowser.Error
		switch {
		case errors.As(err, &denied):
			fileServerProblem(w, 403, "files_forbidden")
		case errors.Is(err, core.ErrNativeDAVRegistered):
			s.davRegistryUncertain = true
			fileServerProblem(w, 409, "dav_source_already_registered")
		case err.Error() == "dav_source_registration_durability_unconfirmed":
			s.davRegistryUncertain = true
			fileServerProblem(w, 503, "dav_registry_unconfirmed")
		default:
			fileServerProblem(w, 503, "dav_source_registration_write")
		}
		return
	}
	fileServerJSON(w, 200, davRegistryResult(draft.selected.Collection, draft.selected.CA, draft.selected.PrivateLAN, draft.selected.PrivateIP))
}
