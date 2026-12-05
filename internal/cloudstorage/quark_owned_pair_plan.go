package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

type quarkPairStep struct {
	Direction string
	State     string
	Name      string
	Remote    Entry
	Local     BaiduPairLocal
	Digest    string
}

type quarkPairPlan struct {
	Steps []quarkPairStep
	proof [32]byte
}

// The complete direct roster establishes protected names, never absence of
// data outside the selected folder. Only entries with independent owned
// digests are eligible to import. Local and remote collisions are not inferred
// from service order, which can change between preview and confirmation.
func planQuarkOwnedPair(folder, binding string, local []BaiduPairLocal, remote Catalog, owned map[string][32]byte, importable func(string) bool) (quarkPairPlan, error) {
	if !quarkUploadID(folder) || binding == "" || len(binding) > 4096 || remote.Coverage != AuthorizedSubset || len(remote.Entries) > quarkMaxItems || len(local) > 256 || importable == nil {
		return quarkPairPlan{}, ErrInvalid
	}
	byLocal := map[string]BaiduPairLocal{}
	byRemote := map[string]Entry{}
	remoteIDs := map[string]bool{}
	keys := map[string]bool{}
	for _, f := range local {
		if !reference115ValidName(f.Name) || (!f.Protected && (f.Bytes < 1 || len(f.SHA256) != 64 || !reference115CanonicalHex(f.SHA256))) {
			return quarkPairPlan{}, ErrInvalid
		}
		k := baiduCompareKey(f.Name)
		if _, present := byLocal[k]; present {
			return quarkPairPlan{}, ErrIncomplete
		}
		byLocal[k] = f
		keys[k] = true
	}
	for _, f := range remote.Entries {
		if !reference115ValidName(f.Name) || !quarkUploadID(f.ID) || f.ID == folder || remoteIDs[f.ID] {
			return quarkPairPlan{}, ErrIncomplete
		}
		k := baiduCompareKey(f.Name)
		if _, present := byRemote[k]; present {
			return quarkPairPlan{}, ErrIncomplete
		}
		byRemote[k] = f
		keys[k] = true
		remoteIDs[f.ID] = true
	}
	order := make([]string, 0, len(keys))
	for k := range keys {
		order = append(order, k)
	}
	slices.SortFunc(order, strings.Compare)
	out := quarkPairPlan{}
	budget, transfers := int64(0), 0
	for _, k := range order {
		a, home := byLocal[k]
		b, there := byRemote[k]
		d, known := owned[b.ID]
		validRemote := known && quarkCDNFileEntry(b, d)
		switch {
		case home && there:
			state := "conflict"
			if !a.Protected && validRemote && int64(a.Bytes) == b.Bytes && a.SHA256 == hex.EncodeToString(d[:]) {
				state = "equal"
			}
			out.Steps = append(out.Steps, quarkPairStep{State: state, Name: a.Name, Local: a, Remote: b})
		case home && !a.Protected && a.Bytes <= maxBinary:
			transfers++
			budget += int64(a.Bytes)
			out.Steps = append(out.Steps, quarkPairStep{Direction: "upload", State: "create-only", Name: a.Name, Local: a, Digest: a.SHA256})
		case there && validRemote && importable(b.Name):
			transfers++
			budget += b.Bytes
			out.Steps = append(out.Steps, quarkPairStep{Direction: "import", State: "create-only", Name: b.Name, Remote: b, Digest: hex.EncodeToString(d[:])})
		}
	}
	if transfers > 4 || budget > maxBinary || len(out.Steps) > 64 {
		return quarkPairPlan{}, ErrInvalid
	}
	// Binding hashes both rosters, not just jobs. A new competing name,
	// reused FID, moved local folder or changed digest invalidates review.
	raw, err := json.Marshal(struct {
		Folder, Binding string
		Local           map[string]BaiduPairLocal
		Remote          map[string]Entry
		Steps           []quarkPairStep
	}{folder, binding, byLocal, byRemote, out.Steps})
	if err != nil {
		return quarkPairPlan{}, ErrInvalid
	}
	out.proof = sha256.Sum256(raw)
	return out, nil
}
