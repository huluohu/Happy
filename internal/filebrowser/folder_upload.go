package filebrowser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"path"
	"sort"
	"strings"
	"time"
)

const MaxFolderUploadBytes = MaxFileBytes
const legacyFolderUploadBytes int64 = 4 * 1024 * 1024

type FolderUploadRequest struct {
	Parent         string `json:"parent"`
	Name           string `json:"name"`
	ParentRevision uint64 `json:"parentRevision"`
	Version        uint64 `json:"version"`
	Generation     uint64 `json:"generation"`
}

// MountedMediaProposal is the bounded, reviewed larger-media wire envelope.
type MountedMediaProposal struct {
	Upload FolderUploadRequest `json:"upload"`
	Bytes  int64               `json:"bytes"`
	SHA256 string              `json:"sha256"`
}

// FolderResumeMeta is a closed wire envelope. All fields are present; Upload
// is null and the unused scalar fields are zero on actions other than start.
type FolderResumeMeta struct {
	Action string               `json:"action"`
	ID     string               `json:"id"`
	Offset int64                `json:"offset"`
	Upload *FolderUploadRequest `json:"upload"`
	Size   int64                `json:"size"`
	SHA256 string               `json:"sha256"`
}

type FolderDownloadRequest struct {
	Parent   string `json:"parent"`
	FileID   string `json:"fileId"`
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"`
}

func (r FolderDownloadRequest) ItemRequest() DownloadRequest {
	return DownloadRequest{FileID: r.FileID, Revision: r.Revision, SHA256: r.SHA256}
}

func folderFileCounts(b FolderBinding, d diskImage, n folderNamespace) (map[dirNodeID]uint64, error) {
	type folderName struct {
		parent dirNodeID
		key    string
	}
	names := map[folderName]bool{}
	for _, v := range n.Nodes {
		if v.Parent != "" {
			names[folderName{v.Parent, NameKey(v.Name)}] = true
		}
	}
	counts := map[dirNodeID]uint64{}
	files, blobs := map[string]bool{}, map[BlobID]bool{}
	var payload int64
	for _, stage := range d.Stages {
		if stage.Owner != b.Owner || stage.Epoch != b.Epoch ||
			(n.MountedStage == nil && stage.Stage.Bytes > MaxFolderUploadBytes) || (stage.Stage.Status != "uploading" && stage.Stage.Status != "discarding") {
			return nil, invalid()
		}
		blobs[stage.Blob] = true
		payload += stage.Stage.Bytes
	}
	for _, record := range d.Records {
		item := record.Item
		parent, placed := n.Files[item.ID]
		_, exists := n.Nodes[parent]
		key := folderName{parent, NameKey(item.Name)}
		if !placed || !exists || !validSizedItem(item, folderItemCeiling(b, parent, item.Name)) ||
			record.Owner != b.Owner || record.Epoch != b.Epoch || !validID(string(record.Blob), "b-") ||
			files[item.ID] || blobs[record.Blob] || names[key] || item.Bytes > MaxPayloadBytes-payload {
			return nil, invalid()
		}
		files[item.ID], blobs[record.Blob], names[key] = true, true, true
		counts[parent]++
		payload += item.Bytes
	}
	return counts, nil
}

// Only the separately opened profile can decode a larger committed media
// item, and only in a non-root folder. The ordinary stage and transfer limit
// is independent and remains unchanged.
func folderItemCeiling(b FolderBinding, parent dirNodeID, name string) int64 {
	if b.LargeMediaProfile == MountedFolderMediaProfile && parent != dirRoot {
		ext := strings.ToLower(path.Ext(name))
		if len(ext) < len(name) && (ext == ".wav" || ext == ".mp4") {
			return MaxMountedFolderMediaBytes
		}
	}
	return MaxFolderUploadBytes
}

func folderNameHeld(d *diskImage, n folderNamespace, parent dirNodeID, name string) bool {
	return folderNameHeldExcept(d, n, parent, name, "")
}

func folderNameHeldExcept(d *diskImage, n folderNamespace, parent dirNodeID, name, exceptFile string) bool {
	return folderNameHeldExceptEntry(d, n, parent, name, exceptFile, "")
}

func folderNameHeldExceptEntry(d *diskImage, n folderNamespace, parent dirNodeID, name, exceptFile string, exceptFolder dirNodeID) bool {
	key := NameKey(name)
	for id, v := range n.Nodes {
		if id != exceptFolder && v.Parent == parent && NameKey(v.Name) == key {
			return true
		}
	}
	for _, r := range d.Records {
		if r.Item.ID != exceptFile && n.Files[r.Item.ID] == parent && NameKey(r.Item.Name) == key {
			return true
		}
	}
	return false
}

// Upload writes one bounded body to the enrolled volume. It reserves its blob
// before I/O; only the terminal commit publishes a file to a selected folder.
func (f *FolderMedia) Upload(a Access, req FolderUploadRequest, body []byte) (Item, error) {
	return f.UploadStream(a, req, io.NopCloser(bytes.NewReader(body)), int64(len(body)))
}

// UploadGuarded stages and verifies a bounded local copy outside the source
// lock. The synchronous guard must either reject or run the terminal metadata
// commit once. The folder writer lane spans both target CAS and publication.
func (f *FolderMedia) UploadGuarded(a Access, req FolderUploadRequest, body []byte, digest string, publish func(func() error) error) (Item, error) {
	if publish == nil {
		return Item{}, failure("files_forbidden")
	}
	return f.uploadStream(a, req, io.NopCloser(bytes.NewReader(body)), int64(len(body)), &digest, false, publish, nil)
}

// UploadGuardedObserved preserves the same authority at terminal publication
// as UploadGuarded, with optional evidence only after an attempted commit.
func (f *FolderMedia) UploadGuardedObserved(a Access, req FolderUploadRequest, body []byte, digest string, publish func(func() error) error) (item Item, attempt Item, err error) {
	if publish == nil {
		return Item{}, Item{}, failure("files_forbidden")
	}
	item, err = f.uploadStream(a, req, io.NopCloser(bytes.NewReader(body)), int64(len(body)), &digest, false, publish, &attempt)
	return
}

// UploadStream accepts one declared-length body. Its bounded staging write is
// never visible as a file until the completed payload has been checked again.
func (f *FolderMedia) UploadStream(a Access, req FolderUploadRequest, body io.ReadCloser, size int64) (Item, error) {
	return f.uploadStream(a, req, body, size, nil, false, nil, nil)
}

// UploadObserved returns a private terminal publication attempt separately
// from the normal receipt. An earlier reservation or staging failure cannot
// supply an attempt, and the attempt alone is never proof of success.
func (f *FolderMedia) UploadObserved(a Access, req FolderUploadRequest, body []byte, digest string) (item Item, attempt Item, err error) {
	item, err = f.uploadStream(a, req, io.NopCloser(bytes.NewReader(body)), int64(len(body)), &digest, false, nil, &attempt)
	return
}

// UploadReviewedStream requires exact approved content in addition to the
// ordinary folder selection and access checks. It does not enlarge the cap.
func (f *FolderMedia) UploadReviewedStream(a Access, req FolderUploadRequest, body io.ReadCloser, size int64, digest string) (Item, error) {
	return f.uploadStream(a, req, body, size, &digest, false, nil, nil)
}

// UploadMountedMediaStream is a private-store operation. Its caller must
// obtain the mounted profile through server-side enrollment and pin the live
// independent volume; the supplied content description cannot grant either.
func (f *FolderMedia) UploadMountedMediaStream(a Access, req FolderUploadRequest, body io.ReadCloser, size int64, digest string) (Item, error) {
	return f.uploadStream(a, req, body, size, &digest, true, nil, nil)
}

// ValidateMountedMediaProposal checks closed metadata shared by the one-shot
// review and the durable writer. It does not admit requests or read storage.
func ValidateMountedMediaProposal(req FolderUploadRequest, size int64, digest string) error {
	if !strings.HasPrefix(req.Parent, "d-") || !lowerHex(req.Parent[2:], 32) ||
		ValidateName(req.Name) != nil || !lowerHex(digest, 64) ||
		req.ParentRevision == 0 || req.ParentRevision > MaxSafeInteger ||
		req.Version == 0 || req.Version > MaxSafeInteger ||
		req.Generation == 0 || req.Generation > MaxSafeInteger {
		return failure("files_invalid")
	}
	ceiling := folderItemCeiling(FolderBinding{LargeMediaProfile: MountedFolderMediaProfile}, dirNodeID(req.Parent), req.Name)
	if size <= MaxFolderUploadBytes || size > ceiling {
		return failure("files_size")
	}
	return nil
}

// PreviewMountedMedia reports the currently matching exact destination. It
// never changes storage or acts as grant to bypass the writer's later CAS.
func (f *FolderMedia) PreviewMountedMedia(a Access, req FolderUploadRequest, size int64, digest string) (FolderRecord, error) {
	var empty FolderRecord
	if f.binding.LargeMediaProfile != MountedFolderMediaProfile {
		return empty, failure("files_forbidden")
	}
	if err := f.admit(a); err != nil {
		return empty, err
	}
	if err := ValidateMountedMediaProposal(req, size, digest); err != nil {
		return empty, err
	}
	s := f.store
	if err := s.begin(); err != nil {
		return empty, err
	}
	defer s.end()
	if err := s.acquire(a.Context(), false); err != nil {
		return empty, err
	}
	defer s.release()
	d, n, err := f.snapshot()
	if err != nil {
		return empty, err
	}
	folder, err := checkFolderUploadTarget(d, n, req, size)
	if err != nil {
		return empty, err
	}
	if err := f.checkMountedMediaRoom(a, size); err != nil {
		return empty, err
	}
	return folderRecord(dirNodeID(req.Parent), folder), nil
}

func (f *FolderMedia) checkMountedMediaRoom(a Access, size int64) error {
	capacity, ok := f.store.storage.(MountedMediaCapacity)
	if !ok {
		return failure("files_storage_unavailable")
	}
	if err := capacity.CheckMountedMediaRoom(size); err != nil {
		return err
	}
	return a.Check()
}

// checkFolderUploadTarget uses the exact same namespace and quota gate in
// preview and final write. Only the final transfer leases the payload.
func checkFolderUploadTarget(d *diskImage, n folderNamespace, req FolderUploadRequest, size int64) (dirNode, error) {
	parent := dirNodeID(req.Parent)
	folder, exists := n.Nodes[parent]
	if !exists || req.ParentRevision != folder.Rev || req.Version != n.Version || req.Generation != d.Generation ||
		len(d.Stages) != 0 || folderNameHeld(d, n, parent, req.Name) {
		return dirNode{}, failure("files_conflict")
	}
	if len(d.Records) >= MaxFilesPerOwner || d.Generation > MaxSafeInteger-4 {
		return dirNode{}, failure("files_capacity")
	}
	var used int64
	for _, r := range d.Records {
		used += r.Item.Bytes
	}
	if size > MaxPayloadBytes-used {
		return dirNode{}, failure("files_capacity")
	}
	return folder, nil
}

// MountedMediaCapacity is required only for the separately enrolled larger
// intake operation. Ordinary uploads keep their existing quota and path.
type MountedMediaCapacity interface {
	CheckMountedMediaRoom(size int64) error
}

func (f *FolderMedia) uploadStream(a Access, req FolderUploadRequest, body io.ReadCloser, size int64, reviewedDigest *string, mounted bool, publish func(func() error) error, observed *Item) (Item, error) {
	s := f.store
	p, err := s.principal(a)
	if err != nil || !sameOwner(f.binding.Owner, f.binding.Epoch, p) {
		return Item{}, failure("files_forbidden")
	}
	if ValidateName(req.Name) != nil || reviewedDigest != nil && !lowerHex(*reviewedDigest, 64) {
		return Item{}, failure("files_invalid")
	}
	ceiling := MaxFolderUploadBytes
	if mounted {
		if f.binding.LargeMediaProfile != MountedFolderMediaProfile {
			return Item{}, failure("files_forbidden")
		}
		if err := ValidateMountedMediaProposal(req, size, *reviewedDigest); err != nil {
			return Item{}, err
		}
		ceiling = MaxMountedFolderMediaBytes
	}
	if body == nil || size < 0 || size > ceiling {
		return Item{}, failure("files_size")
	}
	if err = s.begin(); err != nil {
		return Item{}, err
	}
	defer s.end()
	ctx, stop := context.WithTimeout(a.Context(), TransferTimeout)
	defer stop()
	if err = s.acquire(ctx, true); err != nil {
		return Item{}, err
	}
	held := true
	defer func() {
		if held {
			s.release()
		}
	}()
	d, n, err := f.snapshot()
	if err != nil {
		return Item{}, err
	}
	parent := dirNodeID(req.Parent)
	folder, err := checkFolderUploadTarget(d, n, req, size)
	if err != nil {
		return Item{}, err
	}
	if mounted {
		if err := f.checkMountedMediaRoom(a, size); err != nil {
			return Item{}, err
		}
	}
	id, err := newID("f-")
	if err != nil {
		return Item{}, err
	}
	sid, err := newID("s-")
	if err != nil {
		return Item{}, err
	}
	bid, err := newID("b-")
	if err != nil {
		return Item{}, err
	}
	blob := BlobID(bid)
	expiry := time.Now().UTC().Add(StageLifetime)
	t, err := s.startTransfer(ctx, a, expiry, body)
	if err != nil {
		return Item{}, err
	}
	defer func() {
		t.close()
		s.mu.Lock()
		s.payloads--
		s.mu.Unlock()
	}()
	next := cloneDisk(*d)
	next.Generation++
	next.Stages = append(next.Stages, diskStage{p.owner, p.epoch, blob, p.session,
		Stage{ID: sid, Name: req.Name, Bytes: size, Status: "uploading", ExpiresAt: expiry}})
	if mounted {
		n.MountedStage = &folderMountedStage{ID: sid, Parent: parent, ApprovedSHA256: *reviewedDigest}
	}
	if err = f.commit(a, ctx, d, next, n); err != nil {
		return Item{}, err
	}
	fail := func() (Item, error) {
		s.fence()
		return Item{}, failure("files_storage_uncertain")
	}
	if ctx.Err() != nil || a.Check() != nil {
		return fail()
	}
	w, err := s.storage.CreateBlob(blob)
	if err != nil {
		return fail()
	}
	digest, bodyErr, writeErr := copyFolderUpload(t, body, w, size)
	if writeErr != nil {
		_ = w.Close()
		return fail()
	}
	if bodyErr == nil && reviewedDigest != nil && digest != *reviewedDigest {
		bodyErr = failure("files_conflict")
	}
	if bodyErr == nil {
		if err = w.Verify(); err == nil {
			err = w.Sync()
		}
	}
	if closeErr := w.Close(); err != nil || closeErr != nil {
		return fail()
	}
	if bodyErr == nil {
		bodyErr = t.check()
	}
	if bodyErr != nil {
		// The exact optional stage is unpublished. Release its writer lane
		// before system cleanup. Other writers cannot consume this stage.
		held = false
		s.release()
		if err := s.discard(sid, nil); err != nil {
			return fail()
		}
		return Item{}, bodyErr
	}
	item := Item{ID: id, Name: req.Name, Bytes: size, SHA256: digest, Revision: 1}
	reader, err := s.storage.OpenBlob(blob)
	if err != nil {
		return fail()
	}
	err = verifyPayload(t.ctx, reader, item, t.check, t.progress)
	if closeErr := reader.Close(); err != nil || closeErr != nil {
		return fail()
	}
	d, n, err = f.snapshot()
	if err != nil {
		return fail()
	}

	next = cloneDisk(*d)
	next.Generation++
	next.Stages = next.Stages[:0]
	n.MountedStage = nil
	next.Records = append(next.Records, diskRecord{p.owner, p.epoch, blob, item})
	n.Files = maps.Clone(n.Files)
	if n.Files == nil {
		n.Files = map[string]dirNodeID{}
	}
	n.Files[id] = parent
	n.Nodes = maps.Clone(n.Nodes)
	folder.Rev++
	n.Nodes[parent] = folder
	n.Version++
	if publish != nil {
		// A refusal before publication is safe to discard. Once the terminal
		// commit was attempted, even a failed acknowledgement is uncertain.
		attempted := false
		var result error
		err = publish(func() error {
			if attempted {
				return failure("files_conflict")
			}
			attempted = true
			result = f.commit(a, ctx, d, next, n)
			return result
		})
		if !attempted {
			held = false
			s.release()
			if cleanup := s.discard(sid, nil); cleanup != nil {
				return fail()
			}
			if err == nil {
				err = failure("files_forbidden")
			}
			return Item{}, err
		}
		if err != nil || result != nil {
			if observed != nil {
				*observed = item
			}
			return fail()
		}
	} else if err = f.commit(a, ctx, d, next, n); err != nil {
		if observed != nil {
			*observed = item
		}
		return fail()
	}
	return item, nil
}

// The two errors distinguish a transport interruption, which can safely
// discard the stage, from a storage failure, which requires fencing.
func copyFolderUpload(t *transfer, body io.Reader, out io.Writer, size int64) (digest string, bodyErr, writeErr error) {
	h := sha256.New()
	buf := make([]byte, CopyBufferBytes)
	defer clear(buf)
	var total int64
	for {
		if err := t.check(); err != nil {
			return "", err, nil
		}
		limit := min(int64(len(buf)), size-total+1)
		n, err := body.Read(buf[:limit])
		if n < 0 || int64(n) > limit || int64(n) > size-total {
			return "", failure("files_size"), nil
		}
		if n > 0 {
			if e := t.check(); e != nil {
				return "", e, nil
			}
			written, e := out.Write(buf[:n])
			if e != nil || written != n {
				return "", nil, io.ErrShortWrite
			}
			_, _ = h.Write(buf[:n])
			total += int64(n)
			t.progress()
		}
		if err == io.EOF {
			if total != size {
				return "", failure("files_size"), nil
			}
			return hex.EncodeToString(h.Sum(nil)), nil, nil
		}
		if err != nil || n == 0 {
			return "", failure("files_conflict"), nil
		}
	}
}

func (f *FolderMedia) Files(a Access, parent string) ([]Item, error) {
	if err := f.admit(a); err != nil {
		return nil, err
	}
	if err := f.store.begin(); err != nil {
		return nil, err
	}
	defer f.store.end()
	d, n, err := f.snapshot()
	if err != nil {
		return nil, err
	}
	p := dirNodeID(parent)
	if _, ok := n.Nodes[p]; !ok {
		return nil, failure("files_not_found")
	}
	out := folderItems(d, n, p, false)
	if a.Check() != nil {
		return nil, failure("files_forbidden")
	}
	if blocked, closed := f.store.AuthorityState(); blocked || closed {
		return nil, failure("files_storage_uncertain")
	}
	return out, nil
}

func folderItems(d *diskImage, n folderNamespace, p dirNodeID, trashed bool) []Item {
	out := []Item{}
	for _, r := range d.Records {
		if n.Files[r.Item.ID] == p && r.Item.Trashed == trashed {
			out = append(out, r.Item)
		}
	}
	sort.Slice(out, func(i, j int) bool { return NameKey(out[i].Name) < NameKey(out[j].Name) })
	return out
}

// PrepareReadFile binds the checked, authenticated descriptor to its parent.
func (f *FolderMedia) PrepareReadFile(a Access, parent string, req DownloadRequest) (*Download, error) {
	if err := f.admit(a); err != nil {
		return nil, err
	}
	_, n, err := f.snapshot()
	if err != nil {
		return nil, err
	}
	if actual, ok := n.Files[req.FileID]; !ok || actual != dirNodeID(parent) {
		return nil, failure("files_not_found")
	}
	return f.store.PrepareDownload(a.Context(), a, req)
}

// ReadFile is the all-or-nothing convenience path for local callers. The HTTPS
// endpoint uses the descriptor directly and does not buffer the complete file.
func (f *FolderMedia) ReadFile(a Access, parent string, req DownloadRequest) ([]byte, error) {
	d, err := f.PrepareReadFile(a, parent, req)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	_, err = d.WriteTo(&out)
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
