package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

var alipanStoredID = regexp.MustCompile(`^f-[a-f0-9]{32}$`)
var alipanTargetVersion = regexp.MustCompile(`^ali-v1\.[0-9a-f]{64}$`)
var alipanTargetID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,192}$`)

type alipanImportSelection struct {
	Selected cloudstorage.Entry              `json:"selected"`
	Review   cloudstorage.AlipanImportReview `json:"review"`
}

// The ordinary media scope is zero. Include the registration observation even
// for app-local storage, plus the live native identity for mounted libraries.
func (s *Server) alipanTarget(p core.Principal, source alipanImportSelection, a fb.Access, view fb.FolderListing) (string, string, error) {
	observer, ok := a.(interface{ FolderObservation() string })
	if !ok {
		return "", "", &fb.Error{Code: "files_forbidden"}
	}
	registration := observer.FolderObservation()
	if registration == "" {
		return "", "", &fb.Error{Code: "files_forbidden"}
	}
	scope, err := s.gateway.PairedFolderMediaScope(a)
	if err != nil {
		return "", "", err
	}
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("happy:alipan-open:local-import:v1\x00"))
	enc := json.NewEncoder(mac)
	if err = enc.Encode([]any{p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, source, registration, scope, view.Version, view.Generation}); err != nil {
		return "", "", err
	}
	library := hex.EncodeToString(mac.Sum(nil))
	if err = enc.Encode(view.Current); err != nil {
		return "", "", err
	}
	return library, hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) alipanTargetPreview(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 || len(r.TransferEncoding) > 0 {
		problem(w, 415, "content_type")
		return
	}
	var in struct {
		Selected cloudstorage.Entry              `json:"selected"`
		Review   cloudstorage.AlipanImportReview `json:"review"`
		Parent   string                          `json:"parent"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	row := in.Selected
	if !folderIDWire.MatchString(in.Parent) || row.Kind != cloudstorage.KindBinary || row.DocumentExport != "" || !alipanTargetID.MatchString(row.ID) || row.ID == "root" || !alipanTargetVersion.MatchString(row.Version) || row.Bytes < 0 || row.Bytes > 16<<20 || fb.ValidateName(row.Name) != nil {
		problem(w, 400, "invalid_input")
		return
	}
	lease, err := c.BindAlipanImport(p.Session, in.Review)
	if err != nil {
		problem(w, 412, "alipan_import_review_changed")
		return
	}
	var out struct {
		fb.FolderListing
		Library string `json:"library"`
		Target  string `json:"target"`
	}
	err = s.gateway.WithEnrolledFolderMedia(r.Context(), p, func(v *fb.FolderMedia, a fb.Access) error {
		view, e := v.List(a, in.Parent)
		if e != nil {
			return e
		}
		out.Library, out.Target, e = s.alipanTarget(p, alipanImportSelection{in.Selected, in.Review}, a, view)
		view.Items, view.Trash = nil, nil
		out.FolderListing = view
		return e
	})
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if !lease.Active() || s.runningBuildAuthority(r, p) != http.StatusOK || r.Context().Err() != nil {
		problem(w, 412, "alipan_import_review_changed")
		return
	}
	write(w, 200, out)
}

// alipanObserveLocal has no provider I/O or publication callback. A listing
// after a lost response can show a candidate, never prove which request wrote it.
func (s *Server) alipanObserveLocal(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) > 0 || len(r.TransferEncoding) > 0 {
		problem(w, 415, "content_type")
		return
	}
	var in struct {
		Selected    cloudstorage.Entry              `json:"selected"`
		Review      cloudstorage.AlipanImportReview `json:"review"`
		Destination fb.FolderUploadRequest          `json:"destination"`
		Target      string                          `json:"target"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	d := in.Destination
	if !folderIDWire.MatchString(d.Parent) || len(in.Target) != 64 || d.Name != in.Selected.Name || d.ParentRevision == 0 || d.Version == 0 || d.Generation == 0 || d.ParentRevision > fb.MaxSafeInteger || d.Version > fb.MaxSafeInteger || d.Generation > fb.MaxSafeInteger {
		problem(w, 400, "invalid_input")
		return
	}
	lease, err := c.BindAlipanImport(p.Session, in.Review)
	if err != nil {
		problem(w, 412, "alipan_import_review_changed")
		return
	}
	var out struct {
		Target    string   `json:"target"`
		Candidate *fb.Item `json:"candidate,omitempty"`
	}
	err = s.gateway.WithEnrolledFolderMedia(r.Context(), p, func(v *fb.FolderMedia, a fb.Access) error {
		view, e := v.List(a, d.Parent)
		if e != nil {
			return e
		}
		// Recompute the original seal with today's registration, native mount,
		// folder identity, parent and name. Only counters may have advanced.
		original := view
		original.Current.Revision, original.Version, original.Generation = d.ParentRevision, d.Version, d.Generation
		_, seal, e := s.alipanTarget(p, alipanImportSelection{in.Selected, in.Review}, a, original)
		if e != nil {
			return e
		}
		if !hmac.Equal([]byte(seal), []byte(in.Target)) {
			return &fb.Error{Code: "files_conflict"}
		}
		out.Target = seal
		if view.Current.Revision == d.ParentRevision && view.Version == d.Version && view.Generation == d.Generation {
			return nil
		}
		// One guarded upload stages and publishes (+2 generation), updating
		// the namespace and parent once. Other histories are ambiguous.
		if view.Current.Revision != d.ParentRevision+1 || view.Version != d.Version+1 || view.Generation != d.Generation+2 {
			return &fb.Error{Code: "files_conflict"}
		}
		for i := range view.Items {
			item := &view.Items[i]
			if item.Name == d.Name && item.Bytes == in.Selected.Bytes && item.Revision == 1 && !item.Trashed && alipanStoredID.MatchString(item.ID) {
				out.Candidate = item
				break
			}
		}
		return nil
	})
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if !lease.Active() || s.runningBuildAuthority(r, p) != http.StatusOK || r.Context().Err() != nil {
		problem(w, 412, "alipan_import_review_changed")
		return
	}
	write(w, 200, out)
}
