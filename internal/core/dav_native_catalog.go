package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"

	"happy.local/happy/internal/davsource"
)

const (
	NativeDAVCatalogCapacity = 16
	nativeDAVCatalogMax      = 768 << 10
)

var (
	ErrNativeDAVCatalogChanged     = errors.New("dav_catalog_changed")
	ErrNativeDAVCatalogConflict    = errors.New("dav_catalog_conflict")
	ErrNativeDAVCatalogUnconfirmed = errors.New("dav_source_registration_durability_unconfirmed")
)

type NativeDAVSource struct {
	ID        string             `json:"id"`
	Selection NativeDAVSelection `json:"selection"`
}

type NativeDAVCatalog struct {
	Version  int               `json:"version"`
	Revision uint64            `json:"revision"`
	Active   string            `json:"active"`
	Sources  []NativeDAVSource `json:"sources"`
}

func (c NativeDAVCatalog) Source(id string) (NativeDAVSelection, bool) {
	for _, row := range c.Sources {
		if row.ID == id {
			return row.Selection, true
		}
	}
	return NativeDAVSelection{}, false
}

func (r *NativeDAVRegistry) SourceID(selection NativeDAVSelection) (string, error) {
	row, e := r.catalogSource(selection)
	return row.ID, e
}

func (r *NativeDAVRegistry) catalogSource(selection NativeDAVSelection) (NativeDAVSource, error) {
	raw, err := r.validatedBytes(selection)
	if err != nil {
		return NativeDAVSource{}, err
	}
	return NativeDAVSource{ID: nativeDAVSourceID(raw), Selection: selection}, nil
}

func nativeDAVSourceID(canonical []byte) string {
	id := sha256.Sum256(canonical)
	return "dav-" + hex.EncodeToString(id[:16])
}

func (r *NativeDAVRegistry) catalogBytes(book NativeDAVCatalog) ([]byte, error) {
	if book.Version != 2 || book.Revision == 0 || book.Revision > (1<<53)-1 || book.Active == "" || len(book.Sources) == 0 || len(book.Sources) > NativeDAVCatalogCapacity {
		return nil, davsource.ErrInput
	}
	endpoints := make(map[string]bool, len(book.Sources))
	active, last := false, ""
	for _, row := range book.Sources {
		identity, e := r.catalogSource(row.Selection)
		if e != nil || identity.ID != row.ID || row.ID <= last || endpoints[row.Selection.Collection] {
			return nil, davsource.ErrInput
		}
		last = row.ID
		endpoints[row.Selection.Collection] = true
		active = active || row.ID == book.Active
	}
	if !active {
		return nil, davsource.ErrInput
	}
	raw, e := json.Marshal(book)
	if e != nil || len(raw) > nativeDAVCatalogMax {
		return nil, davsource.ErrInput
	}
	return raw, nil
}

// Catalog observes the exact owner-private registry, with no disk mutation
// during a v1 read. An empty inventory means no registered source.
func (r *NativeDAVRegistry) Catalog() (NativeDAVCatalog, [32]byte, error) {
	root, e := openLocalPrivateInputRoot(r.data)
	if e != nil {
		return NativeDAVCatalog{}, [32]byte{}, davsource.ErrInput
	}
	defer root.Close()
	return r.readCatalog(root)
}

func (r *NativeDAVRegistry) readCatalog(root *os.Root) (NativeDAVCatalog, [32]byte, error) {
	raw, e := localRead(root, NativeDAVRegistrationFilename, nativeDAVCatalogMax)
	if e != nil {
		return NativeDAVCatalog{}, [32]byte{}, davsource.ErrInput
	}
	if raw == nil {
		return NativeDAVCatalog{Version: 2, Sources: []NativeDAVSource{}}, [32]byte{}, nil
	}
	var first NativeDAVSelection
	if json.Unmarshal(raw, &first) == nil && first.Version == 1 {
		expected, e := r.validatedBytes(first)
		if e != nil || !bytes.Equal(raw, expected) {
			return NativeDAVCatalog{}, [32]byte{}, davsource.ErrInput
		}
		row, e := r.catalogSource(first)
		if e != nil {
			return NativeDAVCatalog{}, [32]byte{}, e
		}
		return NativeDAVCatalog{Version: 2, Active: row.ID, Sources: []NativeDAVSource{row}}, sha256.Sum256(raw), nil
	}
	var inventory NativeDAVCatalog
	if json.Unmarshal(raw, &inventory) != nil {
		return NativeDAVCatalog{}, [32]byte{}, davsource.ErrInput
	}
	expected, e := r.catalogBytes(inventory)
	if e != nil || !bytes.Equal(raw, expected) {
		return NativeDAVCatalog{}, [32]byte{}, davsource.ErrInput
	}
	return inventory, sha256.Sum256(raw), nil
}

func (r *NativeDAVRegistry) AddSource(expected [32]byte, selected NativeDAVSelection) (NativeDAVCatalog, error) {
	row, e := r.catalogSource(selected)
	if e != nil {
		return NativeDAVCatalog{}, e
	}
	return r.mutateCatalog(expected, func(before *NativeDAVCatalog) error {
		if len(before.Sources) >= NativeDAVCatalogCapacity {
			return ErrNativeDAVCatalogConflict
		}
		for _, other := range before.Sources {
			if other.Selection.Collection == row.Selection.Collection {
				return ErrNativeDAVCatalogConflict
			}
		}
		before.Sources = append(before.Sources, row)
		slices.SortFunc(before.Sources, func(a, b NativeDAVSource) int { return strings.Compare(a.ID, b.ID) })
		return nil
	})
}

func (r *NativeDAVRegistry) SelectSource(expected [32]byte, id string) (NativeDAVCatalog, error) {
	return r.mutateCatalog(expected, func(before *NativeDAVCatalog) error {
		if _, ok := before.Source(id); !ok || id == before.Active {
			return ErrNativeDAVCatalogConflict
		}
		before.Active = id
		return nil
	})
}

// RotateSourceCA replaces only the trusted certificate, keeping the endpoint
// and network policy fixed. The source ID changes with its trust binding, so
// credentials keyed to the previous ID are never implicitly transferred.
func (r *NativeDAVRegistry) RotateSourceCA(expected [32]byte, id string, ca *x509.Certificate) (NativeDAVCatalog, string, error) {
	if ca == nil {
		return NativeDAVCatalog{}, "", davsource.ErrInput
	}
	return r.replaceSource(expected, id, "", func(selection NativeDAVSelection) (NativeDAVSelection, error) {
		selection.CA = bytes.Clone(ca.Raw)
		return selection, nil
	})
}

// NativeDAVPrivateIPPlan describes a single, offline change to a named
// private source. It contains no credential material.
type NativeDAVPrivateIPPlan struct {
	SourceID          string
	Collection        string
	PreviousPrivateIP string
	PrivateIP         string
	CASHA256          [32]byte
	selection         NativeDAVSelection
}

// PlanSourcePrivateIP shows the exact new identity while leaving the catalog
// unchanged. Only an already pinned DNS-name source can be relocated.
func (r *NativeDAVRegistry) PlanSourcePrivateIP(expected [32]byte, id, ip string) (NativeDAVPrivateIPPlan, error) {
	book, err := r.catalogForPlan(expected)
	if err != nil {
		return NativeDAVPrivateIPPlan{}, err
	}
	_, next, err := r.prepareSourceReplacement(book, id, moveNativeDAVPrivateIP(ip))
	if err != nil {
		return NativeDAVPrivateIPPlan{}, err
	}
	prior, _ := book.Source(id)
	return NativeDAVPrivateIPPlan{next.ID, next.Selection.Collection, prior.PrivateIP,
		next.Selection.PrivateIP, sha256.Sum256(next.Selection.CA), next.Selection}, nil
}

// HasMatchingCredentialSlot checks a staged private file using the same
// validator as the native runtime. It neither contacts the provider nor
// returns the credential. A missing file is not a passing preflight.
func (p NativeDAVPrivateIPPlan) HasMatchingCredentialSlot(directory, dataDir string) bool {
	credentials, err := OpenNativeDAVCredentialDirectory(directory, dataDir)
	if err != nil {
		return false
	}
	checked, err := credentials.Load(p.selection)
	return err == nil && checked != nil
}

// RebindSourcePrivateIP applies the reviewed identity under the catalog write
// lock. The address, CA, and policy are unchanged except for the dial target.
func (r *NativeDAVRegistry) RebindSourcePrivateIP(expected [32]byte, id, ip, expectedNext string) (NativeDAVCatalog, string, error) {
	if expectedNext == "" {
		return NativeDAVCatalog{}, "", ErrNativeDAVCatalogConflict
	}
	return r.replaceSource(expected, id, expectedNext, moveNativeDAVPrivateIP(ip))
}

func moveNativeDAVPrivateIP(ip string) func(NativeDAVSelection) (NativeDAVSelection, error) {
	return func(selection NativeDAVSelection) (NativeDAVSelection, error) {
		if !selection.PrivateLAN || selection.PrivateIP == "" || ip == "" {
			return NativeDAVSelection{}, ErrNativeDAVCatalogConflict
		}
		selection.PrivateIP = ip
		return selection, nil
	}
}

func (r *NativeDAVRegistry) replaceSource(expected [32]byte, id, expectedNext string, update func(NativeDAVSelection) (NativeDAVSelection, error)) (NativeDAVCatalog, string, error) {
	var next string
	book, err := r.mutateCatalog(expected, func(before *NativeDAVCatalog) error {
		idx, row, err := r.prepareSourceReplacement(*before, id, update)
		if err != nil {
			return err
		}
		if expectedNext != "" && row.ID != expectedNext {
			return ErrNativeDAVCatalogConflict
		}
		before.Sources[idx] = row
		if before.Active == id {
			before.Active = row.ID
		}
		slices.SortFunc(before.Sources, func(a, b NativeDAVSource) int { return strings.Compare(a.ID, b.ID) })
		next = row.ID
		return nil
	})
	if err != nil {
		return NativeDAVCatalog{}, "", err
	}
	return book, next, nil
}

// PlanSourceCA computes the replacement identity against the observed catalog
// without altering the active source, registry, or credentials.
func (r *NativeDAVRegistry) PlanSourceCA(expected [32]byte, id string, ca *x509.Certificate) (string, error) {
	if ca == nil {
		return "", davsource.ErrInput
	}
	book, err := r.catalogForPlan(expected)
	if err != nil {
		return "", err
	}
	_, row, err := r.prepareSourceReplacement(book, id, func(selection NativeDAVSelection) (NativeDAVSelection, error) {
		selection.CA = bytes.Clone(ca.Raw)
		return selection, nil
	})
	return row.ID, err
}

func (r *NativeDAVRegistry) catalogForPlan(expected [32]byte) (NativeDAVCatalog, error) {
	book, actual, err := r.Catalog()
	if err != nil {
		return NativeDAVCatalog{}, err
	}
	if expected == ([32]byte{}) || expected != actual {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogChanged
	}
	if book.Revision >= (1<<53)-1 {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogConflict
	}
	return book, nil
}

func (r *NativeDAVRegistry) prepareSourceReplacement(book NativeDAVCatalog, id string, update func(NativeDAVSelection) (NativeDAVSelection, error)) (int, NativeDAVSource, error) {
	idx := slices.IndexFunc(book.Sources, func(row NativeDAVSource) bool { return row.ID == id })
	if idx < 0 {
		return -1, NativeDAVSource{}, ErrNativeDAVCatalogConflict
	}
	selection, err := update(book.Sources[idx].Selection)
	if err != nil {
		return -1, NativeDAVSource{}, err
	}
	row, err := r.catalogSource(selection)
	if err != nil {
		return -1, NativeDAVSource{}, err
	}
	if _, exists := book.Source(row.ID); exists {
		return -1, NativeDAVSource{}, ErrNativeDAVCatalogConflict
	}
	return idx, row, nil
}

func (r *NativeDAVRegistry) ForgetSource(expected [32]byte, id string) (NativeDAVCatalog, error) {
	return r.mutateCatalog(expected, func(before *NativeDAVCatalog) error {
		idx := slices.IndexFunc(before.Sources, func(row NativeDAVSource) bool { return row.ID == id })
		if idx < 0 || id == before.Active {
			return ErrNativeDAVCatalogConflict
		}
		before.Sources = slices.Delete(before.Sources, idx, idx+1)
		return nil
	})
}

func (r *NativeDAVRegistry) mutateCatalog(expected [32]byte, change func(*NativeDAVCatalog) error) (NativeDAVCatalog, error) {
	writeError := errors.New("dav_source_registration_write")
	if expected == ([32]byte{}) {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogChanged
	}
	root, e := openLocalPrivateInputRoot(r.data)
	if e != nil {
		return NativeDAVCatalog{}, writeError
	}
	defer root.Close()
	dir, e := lockNativeDAVCatalog(root)
	if e != nil {
		return NativeDAVCatalog{}, e
	}
	defer dir.Close()
	inventory, actual, e := r.readCatalog(root)
	if e != nil {
		return NativeDAVCatalog{}, e
	}
	if actual != expected {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogChanged
	}
	if inventory.Revision >= (1<<53)-1 {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogConflict
	}
	if e = change(&inventory); e != nil {
		return NativeDAVCatalog{}, e
	}
	inventory.Revision++
	raw, e := r.catalogBytes(inventory)
	if e != nil {
		return NativeDAVCatalog{}, e
	}
	stage := ".files-dav-catalog-" + rand.Text()
	f, e := root.OpenFile(stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return NativeDAVCatalog{}, writeError
	}
	defer root.Remove(stage)
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !localPrivateFile(f, info) {
		return NativeDAVCatalog{}, writeError
	}
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || f.Sync() != nil || f.Close() != nil {
		return NativeDAVCatalog{}, writeError
	}
	// Catch an operator replacing the file outside this directory's lock
	// while the new copy was being prepared, before the point of publication.
	current, e := localRead(root, NativeDAVRegistrationFilename, nativeDAVCatalogMax)
	if e != nil {
		return NativeDAVCatalog{}, writeError
	}
	if sha256.Sum256(current) != expected {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogChanged
	}
	if root.Rename(stage, NativeDAVRegistrationFilename) != nil {
		return NativeDAVCatalog{}, writeError
	}
	if dir.Sync() != nil {
		return NativeDAVCatalog{}, ErrNativeDAVCatalogUnconfirmed
	}
	return inventory, nil
}
