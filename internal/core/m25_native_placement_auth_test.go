//go:build happy_m25_native_proof

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	fb "happy.local/happy/internal/filebrowser"
)

// Stores no password and delegates mutation admission to the currently
// authenticated independent no-writer Gateway over the validated enrollment.
type fixturePlacementAccess struct {
	g        *Gateway
	p        Principal
	binding  initialFolderGuardBinding
	ctx      context.Context
	cancel   context.CancelFunc
	deadline time.Time
	book     uint64
}

func (a *fixturePlacementAccess) OwnerID() string          { return a.p.Actor }
func (a *fixturePlacementAccess) IdentityEpoch() string    { return a.p.IdentityEpoch }
func (a *fixturePlacementAccess) IdentityVersion() uint64  { return a.book }
func (a *fixturePlacementAccess) SessionBinding() string   { return a.p.Session }
func (a *fixturePlacementAccess) Context() context.Context { return a.ctx }
func (a *fixturePlacementAccess) Close()                   { a.cancel() }
func (a *fixturePlacementAccess) Check() error             { return a.AdmitMutation(func() error { return nil }) }
func (a *fixturePlacementAccess) AdmitMutation(fn func() error) error {
	a.g.mu.Lock()
	defer a.g.mu.Unlock()
	if a.ctx.Err() != nil || !a.g.now().Before(a.deadline) || a.g.fileInitializationAuthorityLocked(a.p) != nil ||
		a.binding.OwnerID != a.p.Actor || a.binding.Epoch != a.p.IdentityEpoch || a.g.state.Identity.Version() != a.book || fn == nil {
		return fail("files_forbidden")
	}
	return fn()
}

type fixturePlacementReview struct {
	Binding     initialFolderGuardBinding
	Parent      string
	Revision    uint64
	Outer       [32]byte
	Current     fb.NativeV3FixtureState
	Publication fb.Plan
	Ack         bool
}
type fixturePlacementLease struct {
	origin           *LocalIdentity
	access           *fixturePlacementAccess
	store            *fb.Store
	expected         [32]byte
	rootPath         string
	format           fb.NativeV3FixtureFormat
	review           *fixturePlacementReview
	reviewDigest     [32]byte
	beforeStoreClaim func()
}

func (l *fixturePlacementLease) custody() bool {
	named, e := os.Lstat(l.origin.directory)
	root, re := l.origin.root.Stat(".")
	lock, le := l.origin.g.lock.Stat()
	fresh, fe := l.origin.root.Lstat("state.json.lock")
	raw, be := localRead(l.origin.root, "state.json", stateMaxBytes)
	defer clear(raw)
	return e == nil && re == nil && le == nil && fe == nil && be == nil && os.SameFile(named, root) && os.SameFile(lock, fresh) &&
		localPrivateFile(l.origin.g.lock, lock) && sha256.Sum256(raw) == l.expected
}
func (l *fixturePlacementLease) ready() (fb.NativeV3FixtureState, [32]byte, error) {
	if !l.custody() {
		return fb.NativeV3FixtureState{}, [32]byte{}, fail("files_storage_unavailable")
	}
	medium, e := OpenPrivateFileInspection(l.rootPath)
	if e != nil {
		return fb.NativeV3FixtureState{}, [32]byte{}, e
	}
	im, e := medium.Load()
	ce := medium.Close()
	if e != nil || ce != nil {
		return fb.NativeV3FixtureState{}, [32]byte{}, fail("files_storage_unavailable")
	}
	current, e := l.format.Observe(im)
	return current, im.Identity.SHA256, e
}
func (l *fixturePlacementLease) preview(p Principal, stage, parent string, revision uint64) (*fixturePlacementReview, [32]byte, error) {
	refuse := func() (*fixturePlacementReview, [32]byte, error) { return nil, [32]byte{}, fail("files_conflict") }
	expected, rev := l.format.NativeProofPlacementTarget()
	if !sameAccountPrincipal(l.access.p, p) || l.access.Check() != nil || parent != expected || revision != rev || l.review != nil {
		return refuse()
	}
	s, h, e := l.ready()
	if e != nil || s.StageState != "ready" || s.Pending != 0 || s.Files != 0 {
		return refuse()
	}
	plan, e := l.store.Preview(l.access, fb.Mutation{Operation: "publish", Version: s.CatalogVersion, StageID: stage})
	if e != nil {
		return refuse()
	}
	r := &fixturePlacementReview{l.access.binding, parent, revision, h, s, plan, true}
	raw, e := json.Marshal(r)
	if e != nil {
		return refuse()
	}
	l.review, l.reviewDigest = r, sha256.Sum256(raw)
	return r, l.reviewDigest, nil
}

// Returns only the original Store receipt. The exact placement approval
// currently remains an in-memory proof; it is NOT serialized as receipt evidence.
func (l *fixturePlacementLease) confirm(p Principal, review *fixturePlacementReview, d [32]byte, key string) (fb.Receipt, error) {
	refuse := func() (fb.Receipt, error) { return fb.Receipt{}, fail("files_conflict") }
	if review == nil || l.review != review || !sameAccountPrincipal(l.access.p, p) || d != l.reviewDigest || l.access.Check() != nil {
		return refuse()
	}
	raw, e := json.Marshal(review)
	if e != nil || sha256.Sum256(raw) != d {
		return refuse()
	}
	observed, outer, e := l.ready()
	if e != nil || observed != review.Current || outer != review.Outer || !time.Now().Before(review.Publication.ExpiresAt) || l.access.Check() != nil {
		return refuse()
	}
	l.review = nil
	if l.beforeStoreClaim != nil {
		l.beforeStoreClaim()
	}
	return l.format.ExecuteNativePlacementLedger(l.store, l.access, review.Publication.ID, key, raw, d)
}

func TestM25NativeRealOwnerPlacementAdmission(t *testing.T) {
	testM25NativeOwnerPlacement(t, false, "")
}
func TestM25NativeCreatedFolderThenActualPublish(t *testing.T) {
	testM25NativeOwnerPlacement(t, true, "")
}
func TestM25NativeCreatePublishMoveCombined(t *testing.T) {
	t.Run("complete", func(t *testing.T) { testM25NativeOwnerPlacement(t, true, "complete") })
	t.Run("prepared fenced", func(t *testing.T) { testM25NativeOwnerPlacement(t, true, "fault") })
}
func testM25NativeOwnerPlacement(t *testing.T, creation bool, move string) {
	ctx := context.Background()
	fixture := os.Getenv("HAPPY_M25_LATEST_HTTP_FIXTURE")
	if move != "complete" {
		fixture = ""
	}
	var dataDir, trustDir string
	var seed *Gateway
	if fixture != "" {
		parent, e := openLocalPrivateInputRoot(fixture)
		if e != nil {
			t.Fatal(e)
		}
		defer parent.Close()
		for _, n := range []string{"data", "trust"} {
			if e = parent.Mkdir(n, 0700); e != nil {
				t.Fatal(e)
			}
		}
		dataDir, trustDir = filepath.Join(fixture, "data"), filepath.Join(fixture, "trust")
		seed, e = Open(filepath.Join(dataDir, "state.json"))
		if e != nil {
			t.Fatal(e)
		}
		defer seed.Close()
		if e = seed.installIdentity(fixtureIdentity(t)); e != nil {
			t.Fatal(e)
		}
	} else {
		seed, _ = fileInitializationGateway(t)
	}
	seed.Close()
	c, e := OpenLocalIdentity(seed.path, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	p, e := c.g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "actual origin")
	if e != nil {
		t.Fatal(e)
	}
	initial, d, e := c.g.previewFreshFolderAdmission(p, c.g.state.Version, initialFolderOwnerAcknowledgement{true, true, true})
	if e != nil {
		t.Fatal(e)
	}
	accepted, e := c.g.admitFreshFolderInMemory(p, initial, d)
	if e != nil {
		t.Fatal(e)
	}
	var external *folderReadAnchorSlot
	var initWitness *folderReadAnchorWitness
	var initAnchorBytes, initGenesis []byte
	if move != "" {
		dir := trustDir
		if dir == "" {
			dir = localPrivateDir(t)
		}
		trusted, e := openLocalPrivateInputRoot(dir)
		if e != nil {
			t.Fatal(e)
		}
		defer trusted.Close()
		external, e = newFolderReadAnchorSlot(trusted)
		if e != nil {
			t.Fatal(e)
		}
		initWitness, e = commitClaimedFolderAnchorProof(ctx, c, p, initial, d, accepted)
		if e != nil {
			t.Fatal(e)
		}
		if e = external.install(ctx, initWitness); e != nil {
			t.Fatal(e)
		}
		initAnchorBytes = privateTestBytes(t, filepath.Join(trusted.Name(), trustAnchorRecord))
		initGenesis = privateTestBytes(t, filepath.Join(c.directory, privateFileRootName, "index.json"))
		privateTestWrite(t, filepath.Join(c.directory, folderReadStartupManifestName), initWitness.manifest)
	} else if e = commitClaimedFolderFlightProof(ctx, c, p, initial, d, accepted); e != nil {
		t.Fatal(e)
	}
	initReview := d
	original, e := observeFolderTerminalProof(ctx, c.root)
	if e != nil || original.Job != accepted.Job.ID {
		t.Fatal("initial original state unverified")
	}
	main := privateTestBytes(t, c.g.path)
	base, e := localDecodeState(c.source)
	if e != nil {
		t.Fatal(e)
	}
	freshAuth := &Gateway{state: base, now: time.Now}
	defer freshAuth.Close()
	bind := accepted.Plan.Binding
	real, e := freshAuth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "actual staged owner")
	if e != nil {
		t.Fatal(e)
	}
	other, e := freshAuth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "different actual session")
	if e != nil {
		t.Fatal(e)
	}
	scoped, cancel := context.WithCancel(ctx)
	owned := &fixturePlacementAccess{freshAuth, real, bind, scoped, cancel, time.Now().Add(time.Minute), base.Identity.Version()}
	defer owned.Close()
	path := filepath.Join(c.directory, privateFileRootName)
	format := fb.NewNativeV3FixtureFormat(bind.OwnerID, bind.Epoch, bind.StoreID, bind.Incarnation, sha256.Sum256(main))
	h, e := OpenPrivateFileStorage(path)
	if e != nil {
		t.Fatal(e)
	}
	var checkpoint []byte
	var chosenReceipt fb.NativeCreateReceipt
	var from, to, collision string
	if creation {
		genesis := privateTestBytes(t, filepath.Join(path, "index.json"))
		created, e := format.OpenNativeCreateProof(h)
		if e != nil {
			t.Fatal(e)
		}
		request, d, e := format.PreviewNativeCreate(created, owned, "root", 1, "实际建档")
		if e != nil {
			t.Fatal(e)
		}
		rootFolder, e := format.ConfirmNativeCreate(created, owned, request, d)
		if e != nil {
			t.Fatal(e)
		}
		request, d, e = format.PreviewNativeCreate(created, owned, rootFolder.Review.ID, 1, "内层资料")
		if e != nil {
			t.Fatal(e)
		}
		chosen, e := format.ConfirmNativeCreate(created, owned, request, d)
		chosenReceipt = chosen
		if e != nil {
			t.Fatal(e)
		}
		if move != "" {
			from = rootFolder.Review.ID
			makeFolder := func(parent string, rev uint64, name string) string {
				p, d, e := format.PreviewNativeCreate(created, owned, parent, rev, name)
				if e != nil {
					t.Fatal(e)
				}
				r, e := format.ConfirmNativeCreate(created, owned, p, d)
				if e != nil {
					t.Fatal(e)
				}
				return r.Review.ID
			}
			to = makeFolder("root", 2, "目的地")
			collision = makeFolder("root", 3, "碰撞对照")
			makeFolder(collision, 1, "内层资料")
		}
		if e = created.Close(); e != nil {
			t.Fatal(e)
		}
		checkpoint = privateTestBytes(t, filepath.Join(path, "index.json"))
		format, e = format.WithNativeCreatedCheckpoint(checkpoint, sha256.Sum256(checkpoint), chosen.Review.ID, chosen)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = format.Observe(fb.Image{Identity: fb.ImageIdentity{Present: true, SHA256: sha256.Sum256(genesis)}, Raw: genesis}); e == nil {
			t.Fatal("selected combined reader accepted pre-creation genesis")
		}
		h, e = OpenPrivateFileStorage(path)
		if e != nil {
			t.Fatal(e)
		}
	}
	target, targetRev := format.NativeProofPlacementTarget()
	store, e := format.Open(h)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	l := &fixturePlacementLease{origin: c, access: owned, store: store, expected: sha256.Sum256(main), rootPath: path, format: format}
	body := []byte("real scoped publication")
	staged, e := store.Reserve(owned, "publish.txt", int64(len(body)))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.Upload(ctx, owned, staged.ID, bytes.NewReader(body)); e != nil {
		t.Fatal(e)
	}
	index := filepath.Join(path, "index.json")
	before := privateTestBytes(t, index)
	if _, _, e = l.preview(real, staged.ID, "root", 1); e == nil {
		t.Fatal("different requested parent accepted")
	}
	if _, _, e = l.preview(real, staged.ID, target, targetRev+1); e == nil {
		t.Fatal("wrong requested parent revision accepted")
	}
	review, proof, e := l.preview(real, staged.ID, target, targetRev)
	if e != nil {
		t.Fatal(e)
	}
	const key = "k-00000000000000000000000000000004"
	if _, e = l.confirm(other, review, proof, key); e == nil {
		t.Fatal("other genuine session admitted")
	}
	review.Outer[0] ^= 1
	if _, e = l.confirm(real, review, proof, key); e == nil {
		t.Fatal("changed approved preimage admitted")
	}
	review.Outer[0] ^= 1
	l.access.deadline = time.Now().Add(-time.Second)
	if _, e = l.confirm(real, review, proof, key); e == nil {
		t.Fatal("expired authority admitted")
	}
	l.access.deadline = time.Now().Add(time.Minute)
	if !bytes.Equal(before, privateTestBytes(t, index)) {
		t.Fatal("refused placements wrote media")
	}
	// Interleave after the wrapper's exact last preflight and before Store
	// gets its transaction and enters the real Gateway admission callback.
	// A genuinely authenticated second session for the same owner reserves
	// an independent stage on this exact catalog, without changing catalogVersion.
	altCtx, stopAlt := context.WithCancel(ctx)
	defer stopAlt()
	alt := &fixturePlacementAccess{freshAuth, other, bind, altCtx, stopAlt, time.Now().Add(time.Minute), base.Identity.Version()}
	var intervening fb.Stage
	var newer []byte
	l.beforeStoreClaim = func() {
		var err error
		intervening, err = store.Reserve(alt, "later.txt", 11)
		if err != nil {
			t.Fatal(err)
		}
		newer = privateTestBytes(t, index)
	}
	if r, err := l.confirm(real, review, proof, key); err == nil || r.Status != "" || !bytes.Equal(newer, privateTestBytes(t, index)) {
		t.Fatal("stale preimage created its own result or media")
	}
	if st, err := store.ReadStage(alt, intervening.ID); err != nil || st.Status != "reserved" {
		t.Fatal("intervening authorized stage lost", err)
	}
	l.beforeStoreClaim = nil
	if err := store.CancelStage(alt, intervening.ID); err != nil {
		t.Fatal(err)
	}
	review, proof, e = l.preview(real, staged.ID, target, targetRev)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := l.confirm(real, review, proof, key)
	if e != nil || receipt.Status != "committed" || receipt.PlanID != review.Publication.ID || receipt.PlanDigest != review.Publication.Digest {
		t.Fatal("exact reviewed real authority failed", e)
	}
	native, e := OpenPrivateFileInspection(path)
	if e != nil {
		t.Fatal(e)
	}
	published := sha256.Sum256(privateTestBytes(t, index))
	ledger, committed, e := format.InspectNativePlacementLedger(ctx, native)
	native.Close()
	if e != nil || !reflect.DeepEqual(committed, receipt) || !bytes.Contains(ledger, []byte(target)) {
		t.Fatal("exact durable placement ledger failed", e)
	}
	// Another authorized stage changes the native outer bytes and leaves
	// the original immutable placement receipt exactly as committed.
	afterStage, e := store.Reserve(alt, "future.txt", 7)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.CancelStage(alt, afterStage.ID); e != nil {
		t.Fatal(e)
	}
	if e = store.Close(); e != nil {
		t.Fatal(e)
	}
	freshStorage, e := OpenPrivateFileInspection(path)
	if e != nil {
		t.Fatal(e)
	}
	retained, again, e := format.InspectNativePlacementLedger(ctx, freshStorage)
	if creation {
		raw, err := format.NativeCreatedCheckpoint(ctx, freshStorage)
		if err != nil || !bytes.Equal(raw, checkpoint) {
			t.Fatal("real exact creation history changed", err)
		}
	}
	freshStorage.Close()
	if e != nil || !bytes.Equal(ledger, retained) || !reflect.DeepEqual(again, receipt) {
		t.Fatal("placement history changed after native reopen", e)
	}
	if creation {
		h, e := OpenPrivateFileStorage(path)
		if e != nil {
			t.Fatal(e)
		}
		reopened, e := format.Open(h)
		if e != nil {
			h.Close()
			t.Fatal(e)
		}
		defer reopened.Close()
		grant, e := freshAuth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cold new scoped combined")
		if e != nil {
			t.Fatal(e)
		}
		ro, stop := context.WithCancel(ctx)
		defer stop()
		cold := &fixturePlacementAccess{freshAuth, grant, bind, ro, stop, time.Now().Add(time.Minute), base.Identity.Version()}
		var restored bytes.Buffer
		if e = reopened.Download(ctx, cold, fb.DownloadRequest{FileID: receipt.FileID, Revision: receipt.After.Revision, SHA256: receipt.After.SHA256}, &restored); e != nil || !bytes.Equal(body, restored.Bytes()) {
			t.Fatal("combined cold exact bytes", e)
		}
	}
	if move != "" {
		ctx := context.Background()
		publication := privateTestBytes(t, index)
		base := sha256.Sum256(publication)
		m, e := format.WithNativeMovement(publication, base, receipt)
		if e != nil {
			t.Fatal(e)
		}
		media, e := OpenPrivateFileStorage(path)
		if e != nil {
			t.Fatal(e)
		}
		s, e := m.Open(media, base)
		if e != nil {
			t.Fatal(e)
		}
		defer s.Close()
		if _, _, e = m.Preview(s, owned, from, collision, target); e == nil || !bytes.Equal(publication, privateTestBytes(t, index)) {
			t.Fatal("native collision changed verified pair")
		}
		r, d, e := m.Preview(s, owned, from, to, target)
		if e != nil {
			t.Fatal(e)
		}
		hits := 0
		media.(*privateFileStorage).fault = func(at string) error {
			if at == "before_rename" {
				hits++
				if hits == 2 && move == "fault" {
					return errors.New("owned move terminal uncertainty")
				}
			}
			return nil
		}
		wrong := d
		wrong[0] ^= 1
		if _, _, e := external.commitMoveHead(ctx, c, initWitness, m, s, owned, r, wrong); e == nil || !external.absentHeadName(folderCurrentPending) || !bytes.Equal(publication, privateTestBytes(t, index)) {
			t.Fatal("wrong consent affected separate trust or actual publication")
		}
		completed, current, e := external.commitMoveHead(ctx, c, initWitness, m, s, owned, r, d)
		if !bytes.Equal(initAnchorBytes, privateTestBytes(t, filepath.Join(external.root.Name(), trustAnchorRecord))) {
			t.Fatal("immutable genesis trust changed")
		}
		if hits != 2 {
			t.Fatal("expected two real native moves", hits)
		}
		assertGenesisRollbackDenied := func(live *folderLatestReadSession) {
			t.Helper()
			c.Close()
			before := privateTestBytes(t, index)
			// Restore the actual original empty media, including removing the
			// ordinary blob from the native inventory, while preserving root
			// inode, main and canonical manifest.
			files, e := os.ReadDir(path)
			if e != nil {
				t.Fatal(e)
			}
			held, e := os.MkdirTemp(filepath.Dir(c.directory), "owned-rollback-inventory-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.Remove(held)
			blobs, temps := 0, 0
			for _, f := range files {
				if f.Name() == "index.json" {
					continue
				}
				if f.IsDir() {
					t.Fatal("unexpected fixture directory")
				}
				if len(f.Name()) == 34 && f.Name()[:2] == "b-" {
					blobs++
				} else if move == "fault" && privateFileTemp(f.Name()) {
					temps++
				} else {
					t.Fatal("unexpected fixture inventory")
				}
				if e = os.Rename(filepath.Join(path, f.Name()), filepath.Join(held, f.Name())); e != nil {
					t.Fatal(e)
				}
			}
			if blobs != 1 || (move == "fault" && temps != 1) {
				t.Fatal("fixture must have exact ordinary blob")
			}
			privateTestWrite(t, index, initGenesis)
			if live == nil {
				control, e := openFolderReadOnlyStartup(ctx, c.directory, initWitness.record.Manifest)
				if e != nil {
					t.Fatal("restored bytes weren't actual fresh genesis even without slot", e)
				}
				control.Close()
			} else if view, e := live.read(ctx, target); e == nil || view.Generation != 0 || view.View.Folder != "" {
				t.Fatal("held latest lease returned physically restored genesis")
			}

			if got, e := external.open(ctx, c.directory); e == nil || got != nil {
				if got != nil {
					got.Close()
				}
				t.Fatal("external head permitted restored genesis")
			}
			if !bytes.Equal(initGenesis, privateTestBytes(t, index)) {
				t.Fatal("genesis refusal wrote native state")
			}
			privateTestWrite(t, index, before)
			copies, e := os.ReadDir(held)
			if e != nil {
				t.Fatal(e)
			}
			for _, b := range copies {
				if e = os.Rename(filepath.Join(held, b.Name()), filepath.Join(path, b.Name())); e != nil {
					t.Fatal(e)
				}
			}
		}

		if move == "fault" {
			if e == nil || current != ([32]byte{}) || completed.Status == "committed" {
				t.Fatal("prepared move claimed success")
			}
			if !external.absentHeadName(folderCurrentHead) || external.absentHeadName(folderCurrentPending) {
				t.Fatal("native uncertainty advanced head")
			}
			pending := privateTestBytes(t, index)
			if _, _, e := external.commitMoveHead(ctx, c, initWitness, m, s, owned, r, d); e == nil || !bytes.Equal(pending, privateTestBytes(t, index)) {
				t.Fatal("external unknown replay advanced")
			}
			if v, err := m.List(s, owned, to, sha256.Sum256(pending)); err == nil || len(v) != 0 {
				t.Fatal("prepared appeared as verified moved graph")
			}
			if _, _, err := m.Confirm(s, owned, r, d); err == nil || !bytes.Equal(pending, privateTestBytes(t, index)) {
				t.Fatal("prepared move reissued")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reader, err := OpenPrivateFileInspection(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = m.Inspect(ctx, reader, sha256.Sum256(pending)); err == nil {
				reader.Close()
				t.Fatal("cold prepared native read returned committed data")
			}
			if err = reader.Close(); err != nil {
				t.Fatal(err)
			}
			assertGenesisRollbackDenied(nil)
		} else {
			if e != nil || completed.Status != "committed" || current != sha256.Sum256(privateTestBytes(t, index)) {
				t.Fatal("actual reviewed move", e)
			}
			if e = s.Close(); e != nil {
				t.Fatal(e)
			}
			reader, e := OpenPrivateFileInspection(path)
			if e != nil {
				t.Fatal(e)
			}
			z, frozen, e := m.Inspect(ctx, reader, current)
			if reader.Close() != nil || e != nil || z != completed || !bytes.Equal(frozen, publication) {
				t.Fatal("cold native move failed historical receipt retention", e)
			}
			h, e := OpenPrivateFileStorage(path)
			if e != nil {
				t.Fatal(e)
			}
			if old, e := m.Open(h, base); e == nil {
				old.Close()
				t.Fatal("old publication anchor qualified current view")
			}
			if e = h.Close(); e != nil {
				t.Fatal(e)
			}
			h, e = OpenPrivateFileStorage(path)
			if e != nil {
				t.Fatal(e)
			}
			newStore, e := m.Open(h, current)
			if e != nil {
				t.Fatal(e)
			}
			defer newStore.Close()
			second, e := freshAuth.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "cold after real move")
			if e != nil {
				t.Fatal(e)
			}
			ro, stop := context.WithCancel(ctx)
			defer stop()
			acc := &fixturePlacementAccess{freshAuth, second, bind, ro, stop, time.Now().Add(time.Minute), freshAuth.state.Identity.Version()}
			old, e := m.List(newStore, acc, from, current)
			if e != nil || len(old) != 0 {
				t.Fatal("moved folder still in old parent", e)
			}
			now, e := m.List(newStore, acc, to, current)
			if e != nil || len(now) != 1 || now[target] != "内层资料" {
				t.Fatal("moved folder missing destination", e)
			}
			child, e := m.List(newStore, acc, target, current)
			if e != nil || len(child) != 1 || child[receipt.FileID] != receipt.After.Name {
				t.Fatal("moved child file identity changed", e)
			}
			var bytesBack bytes.Buffer
			retained, e := newStore.Receipt(acc, receipt.PlanID)
			if e != nil || !reflect.DeepEqual(receipt, retained) || newStore.Download(ctx, acc, fb.DownloadRequest{FileID: receipt.FileID, Revision: receipt.After.Revision, SHA256: receipt.After.SHA256}, &bytesBack) != nil ||
				!bytes.Equal(body, bytesBack.Bytes()) {
				t.Fatal("cold exact original native payload or receipt lost")
			}
			if e = newStore.Close(); e != nil {
				t.Fatal(e)
			}

			latest := privateTestBytes(t, index)
			if _, _, e := external.commitMoveHead(ctx, c, initWitness, m, s, owned, r, d); e == nil || !bytes.Equal(latest, privateTestBytes(t, index)) {
				t.Fatal("committed one-shot head replay")
			}
			trustPath := external.root.Name()
			external.root.Close()
			reopenTrust, e := openLocalPrivateInputRoot(trustPath)
			if e != nil {
				t.Fatal(e)
			}
			defer reopenTrust.Close()
			external, e = newFolderReadAnchorSlot(reopenTrust)
			if e != nil {
				t.Fatal(e)
			}
			if out := os.Getenv("HAPPY_M25_HTTP_JOIN_FIXTURE"); out != "" {
				saveMovedHTTPJoinFixture(t, out, c.directory, bind, checkpoint, chosenReceipt, publication, receipt, completed, current, original, initReview)
			}
			manifest := movedReadManifest{"moved-v3-read-only", sha256.Sum256(main), current, bind, initReview, original, completed.ID}
			raw, e := json.Marshal(manifest)
			if e != nil {
				t.Fatal(e)
			}
			mp := filepath.Join(c.directory, movedReadManifestName)
			privateTestWrite(t, mp, raw)
			pin := sha256.Sum256(raw)
			input := filepath.Join(localPrivateDir(t), "owner.json")
			privateTestWrite(t, input, []byte(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`))
			if _, e = dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed); e == nil {
				t.Fatal("read bypassed original held lock")
			}
			c.Close()
			anchored, e := external.readProvenHead(ctx, c.directory, m)
			if e != nil || anchored.Current != current || anchored.Before != base || anchored.Terminal != completed {
				t.Fatal("external native current head cold reopen", e)
			}
			assertGenesisRollbackDenied(nil)
			if bad, e := openFolderLatestReadSession(ctx, external, c.directory, m, "fixture-owner", "wrong synthetic password"); e == nil || bad != nil {
				t.Fatal("wrong login acquired latest session")
			}
			held, e := openFolderLatestReadSession(ctx, external, c.directory, m, "fixture-owner", "synthetic persistent identity fixture")
			if e != nil {
				t.Fatal("genuine current enrolled owner could not open", e)
			}
			defer held.Close()
			actual, e := held.read(ctx, target)
			if e != nil || actual.Generation != completed.Generation || actual.View.Parent != to || len(actual.View.Files) != 1 ||
				actual.View.Files[0].ID != receipt.FileID || actual.View.Files[0].Bytes != int64(len(body)) {
				t.Fatal("bound current owned native view mismatched", e)
			}
			if second, e := openFolderLatestReadSession(ctx, external, c.directory, m, "fixture-owner", "synthetic persistent identity fixture"); e == nil || second != nil {
				t.Fatal("held latest lease not exclusive")
			}
			if out, e := held.read(ctx, from); e == nil || out.Generation != 0 {
				t.Fatal("unexpected folder returned")
			}
			assertGenesisRollbackDenied(held)
			privateTestWrite(t, index, publication)
			if out, e := held.read(ctx, target); e == nil || out.Generation != 0 || !bytes.Equal(publication, privateTestBytes(t, index)) {
				t.Fatal("held read returned old publication")
			}
			privateTestWrite(t, index, latest)
			pend := filepath.Join(trustPath, folderCurrentPending)
			privateTestWrite(t, pend, []byte("owned pending fixture"))
			if out, e := held.read(ctx, target); e == nil || out.Generation != 0 {
				t.Fatal("held read returned pending")
			}
			if e = os.Remove(pend); e != nil {
				t.Fatal(e)
			}
			held.revoke()
			if out, e := held.read(ctx, target); e == nil || out.Generation != 0 {
				t.Fatal("held read returned retired owner")
			}
			held.Close()
			held.Close()
			if out, e := held.read(ctx, target); e == nil || out.Generation != 0 {
				t.Fatal("closed lease returned view")
			}

			got, e := dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed)
			if e != nil || got.Folder != target || got.Parent != to || len(got.Files) != 1 || got.Files[0].ID != receipt.FileID ||
				got.Files[0].Name != receipt.After.Name || got.Files[0].Bytes != int64(len(body)) {
				t.Fatal("exact authenticated moved startup", e)
			}
			privateTestWrite(t, index, publication)
			if got, e := external.readProvenHead(ctx, c.directory, m); e == nil || got != (folderCurrentHeadRecord{}) {
				t.Fatal("actual stale native preimage selected as external head")
			}
			if out, e := dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed); e == nil || out.Folder != "" || !bytes.Equal(publication, privateTestBytes(t, index)) {
				t.Fatal("physically swapped older publication qualified latest view")
			}
			mixed, err := fb.InitialImage(bind.StoreID)
			if err != nil {
				t.Fatal(err)
			}
			privateTestWrite(t, index, mixed)
			if out, e := dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed); e == nil || out.Folder != "" || !bytes.Equal(mixed, privateTestBytes(t, index)) {
				t.Fatal("legacy mixed media qualified moved view")
			}
			privateTestWrite(t, index, latest)
			if fixture != "" {
				history, e := json.Marshal(LatestAnchoredProofHistory{checkpoint, chosenReceipt, publication, receipt})
				if e != nil {
					t.Fatal(e)
				}
				privateTestWrite(t, filepath.Join(trustDir, "fixture-history.json"), history)
				privateTestWrite(t, filepath.Join(trustDir, "fixture-genesis.json"), initGenesis)
			}

			privateTestWrite(t, input, []byte(`{"username":"fixture-owner","password":"wrong synthetic password"}`))
			if out, e := dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed); e == nil || out.Folder != "" {
				t.Fatal("missing new owner proof returned a view")
			}
			privateTestWrite(t, input, []byte(`{"username":"fixture-owner","password":"synthetic persistent identity fixture"}`))
			journal := filepath.Join(c.directory, localJournalName)
			privateTestWrite(t, journal, []byte("owned pending"))
			if out, e := dispatchMovedReadFixture(ctx, c.directory, input, pin, m, completed); e == nil || out.Folder != "" {
				t.Fatal("pending main returned view")
			}
			if e = os.Remove(journal); e != nil {
				t.Fatal(e)
			}
			if !bytes.Equal(latest, privateTestBytes(t, index)) || !bytes.Equal(main, privateTestBytes(t, c.g.path)) {
				t.Fatal("read-only moved startup altered exact bytes")
			}
		}
	}
	published = sha256.Sum256(privateTestBytes(t, index))
	freshAuth.RevokeAccountSession(real)
	if owned.Check() == nil {
		t.Fatal("real revoked authority still valid")
	}
	if _, e = l.confirm(real, review, proof, key); e == nil || sha256.Sum256(privateTestBytes(t, index)) != published {
		t.Fatal("revoked/repeated confirmation altered media")
	}
	if !bytes.Equal(main, privateTestBytes(t, c.g.path)) {
		t.Fatal("original init terminal changed")
	}
}
