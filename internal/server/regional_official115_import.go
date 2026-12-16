package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
	fb "happy.local/happy/internal/filebrowser"
)

type official115Selection struct {
	Folder       string             `json:"folder"`
	ReadRevision string             `json:"readRevision"`
	Selected     cloudstorage.Entry `json:"selected"`
}

var official115StoredID = regexp.MustCompile(`^f-[0-9a-f]{32}$`)
var official115SelectedID = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var official115SelectedVersion = regexp.MustCompile(`^[0-9a-f]{40}:-?(0|[1-9][0-9]{0,18})$`)

// Ordinary libraries intentionally have no native mount scope. Bind their
// registration as well, without changing the shared placement semantics.
func official115Observation(a fb.Access) string {
	source, ok := a.(interface{ FolderObservation() string })
	if !ok {
		return ""
	}
	observed := source.FolderObservation()
	if len(observed) != 64 {
		return ""
	}
	return observed
}

func same115Observation(a fb.Access, expected string) bool {
	return len(expected) == 64 && hmac.Equal([]byte(official115Observation(a)), []byte(expected))
}

// The browser receives comparisons only, never raw storage identity. The
// first stays stable during folder navigation; the second binds the exact
// displayed target. Neither substitutes for the owner or original lease.
func (s *Server) official115Target(p core.Principal, source official115Selection, registration string, scope core.MountedFolderMediaReviewScope, view fb.FolderListing) (string, string) {
	mac := hmac.New(sha256.New, s.stampKey[:])
	mac.Write([]byte("happy:115-open:local-import:v2\x00"))
	enc := json.NewEncoder(mac)
	_ = enc.Encode([]any{p.Actor, p.Session, p.IdentityEpoch, p.AuthVersion, source, registration, scope, view.Version, view.Generation})
	library := hex.EncodeToString(mac.Sum(nil))
	_ = enc.Encode(view.Current)
	return library, hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) reviewed115Import(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider, preview bool) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		problem(w, 415, "content_type")
		return
	}
	var source official115Selection
	var parent, seal string
	var dest fb.FolderUploadRequest
	if preview {
		var in struct {
			Source official115Selection `json:"source"`
			Parent string               `json:"parent"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		source, parent = in.Source, in.Parent
	} else {
		var in struct {
			Source      official115Selection   `json:"source"`
			Destination fb.FolderUploadRequest `json:"destination"`
			Target      string                 `json:"target"`
			Confirm     bool                   `json:"confirm"`
		}
		if !decodeFrontendTLS(w, r, &in) {
			return
		}
		if !in.Confirm || len(in.Target) != 64 || in.Destination.Name != in.Source.Selected.Name ||
			in.Destination.ParentRevision == 0 || in.Destination.Version == 0 || in.Destination.Generation == 0 {
			problem(w, 400, "invalid_input")
			return
		}
		source, dest, seal, parent = in.Source, in.Destination, in.Target, in.Destination.Parent
	}
	row := source.Selected
	if !valid115ImportSelection(parent, row) {
		problem(w, 400, "invalid_input")
		return
	}
	lease, err := c.BindOfficial115ScheduledRead(p.Session, source.Folder, source.ReadRevision)
	if err != nil {
		problem(w, 412, "official115_import_changed")
		return
	}
	deadline := time.Now().Add(65 * time.Second)
	writer := http.NewResponseController(w)
	_ = writer.SetWriteDeadline(deadline)
	defer writer.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()

	var listing fb.FolderListing
	var library, target string
	check := func(v *fb.FolderMedia, a fb.Access) error {
		scope, e := s.gateway.PairedFolderMediaScope(a)
		if e != nil {
			return e
		}
		listing, e = v.List(a, parent)
		if e != nil {
			return e
		}
		registration := official115Observation(a)
		if registration == "" {
			return &fb.Error{Code: "files_storage_unavailable"}
		}
		library, target = s.official115Target(p, source, registration, scope, listing)
		if preview {
			return nil
		}
		if !hmac.Equal([]byte(target), []byte(seal)) || dest.ParentRevision != listing.Current.Revision || dest.Version != listing.Version || dest.Generation != listing.Generation {
			return &fb.Error{Code: "files_conflict"}
		}
		for _, item := range append(listing.Items, listing.Trash...) {
			if fb.NameKey(item.Name) == fb.NameKey(row.Name) {
				return &fb.Error{Code: "files_conflict"}
			}
		}
		for _, dir := range listing.Children {
			if fb.NameKey(dir.Name) == fb.NameKey(row.Name) {
				return &fb.Error{Code: "files_conflict"}
			}
		}
		return nil
	}
	if err = s.gateway.WithEnrolledFolderMedia(ctx, p, check); err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if !lease.Active() || s.runningBuildAuthority(r, p) != http.StatusOK || ctx.Err() != nil {
		problem(w, 412, "official115_import_changed")
		return
	}
	if preview {
		listing.Items, listing.Trash = nil, nil
		write(w, 200, struct {
			fb.FolderListing
			Library string `json:"library"`
			Target  string `json:"target"`
		}{listing, library, target})
		return
	}

	var imported fb.Item
	var failure error
	guarded := lease.Guard(ctx, func() bool { return s.runningBuildAuthority(r, p) == http.StatusOK })
	err = lease.ReadImport(guarded, row, func(file cloudstorage.Download, publish func(func() error) error) error {
		failure = s.gateway.WithEnrolledFolderMedia(ctx, p, func(v *fb.FolderMedia, a fb.Access) error {
			if e := check(v, a); e != nil {
				return e
			}
			var e error
			imported, e = v.UploadGuarded(a, dest, file.Data, file.SHA256, publish)
			if e == nil && (!official115StoredID.MatchString(imported.ID) || imported.Name != row.Name ||
				imported.Bytes != row.Bytes || imported.SHA256 != file.SHA256 || imported.Revision != 1 || imported.Trashed) {
				return &fb.Error{Code: "files_storage_uncertain"}
			}
			return e
		})
		return failure
	})
	if failure != nil {
		fileInitializationProblem(w, failure)
		return
	}
	if !s.regionalAfterProvider(w, r, p, err) {
		return
	}
	if !lease.Active() || ctx.Err() != nil {
		problem(w, 503, "files_storage_uncertain")
		return
	}
	write(w, 201, struct {
		fb.Item
		Target string `json:"target"`
	}{imported, target})
}

func valid115ImportSelection(parent string, row cloudstorage.Entry) bool {
	return folderIDWire.MatchString(parent) && row.Kind == cloudstorage.KindBinary && row.DocumentExport == "" &&
		official115SelectedID.MatchString(row.ID) && official115SelectedVersion.MatchString(row.Version) &&
		row.Bytes >= 0 && row.Bytes <= 16<<20 && fb.ValidateName(row.Name) == nil
}

// The original POST may have published without a receipt. This path has no
// provider I/O or writer, and can return only a local candidate, not a receipt.
func (s *Server) observe115Import(w http.ResponseWriter, r *http.Request, p core.Principal, provider regionalStorageProvider) {
	w.Header().Set("Cache-Control", "no-store")
	c, ok := provider.(*cloudstorage.BrowserConnection)
	if !ok {
		problem(w, 404, "cloud_storage_unavailable")
		return
	}
	if r.Header.Get("Content-Encoding") != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
		problem(w, 415, "content_type")
		return
	}
	var in struct {
		Source      official115Selection   `json:"source"`
		Destination fb.FolderUploadRequest `json:"destination"`
		Target      string                 `json:"target"`
	}
	if !decodeFrontendTLS(w, r, &in) {
		return
	}
	d, row := in.Destination, in.Source.Selected
	if !valid115ImportSelection(d.Parent, row) || len(in.Target) != 64 || d.Name != row.Name ||
		d.ParentRevision == 0 || d.Version == 0 || d.Generation == 0 ||
		d.ParentRevision > fb.MaxSafeInteger || d.Version > fb.MaxSafeInteger || d.Generation > fb.MaxSafeInteger {
		problem(w, 400, "invalid_input")
		return
	}
	lease, err := c.BindOfficial115ScheduledRead(p.Session, in.Source.Folder, in.Source.ReadRevision)
	if err != nil {
		problem(w, 412, "official115_import_changed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), fb.ControlTimeout)
	defer cancel()
	view, err := s.gateway.ObserveEnrolledImportCandidate(ctx, p, d.Parent, row.Name, row.Version[:40], row.Bytes, func(view fb.FolderListing, a fb.Access) (bool, error) {
		if !lease.Active() {
			return false, &fb.Error{Code: "files_forbidden"}
		}
		scope, err := s.gateway.PairedFolderMediaScope(a)
		if err != nil {
			return false, err
		}
		registration := official115Observation(a)
		if registration == "" {
			return false, &fb.Error{Code: "files_storage_unavailable"}
		}
		before := view
		before.Current.Revision, before.Version, before.Generation = d.ParentRevision, d.Version, d.Generation
		_, seal := s.official115Target(p, in.Source, registration, scope, before)
		if !hmac.Equal([]byte(seal), []byte(in.Target)) {
			return false, &fb.Error{Code: "files_conflict"}
		}
		if view.Current.Revision == d.ParentRevision && view.Version == d.Version && view.Generation == d.Generation {
			return false, nil
		}
		if view.Current.Revision != d.ParentRevision+1 || view.Version != d.Version+1 || view.Generation != d.Generation+2 {
			return false, &fb.Error{Code: "files_conflict"}
		}
		return true, nil
	})
	if err != nil {
		fileInitializationProblem(w, err)
		return
	}
	if !lease.Active() || s.runningBuildAuthority(r, p) != http.StatusOK || ctx.Err() != nil {
		problem(w, 412, "official115_import_changed")
		return
	}
	out := struct {
		Target    string   `json:"target"`
		Candidate *fb.Item `json:"candidate,omitempty"`
	}{Target: in.Target}
	if len(view.Items) == 1 && official115StoredID.MatchString(view.Items[0].ID) {
		out.Candidate = &view.Items[0]
	}
	write(w, 200, out)
}
