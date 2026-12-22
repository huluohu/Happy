package cloudstorage

import (
	"fmt"
	"slices"
	"strings"
)

// ErrBaiduPairRoundLimit means no part of the over-limit plan was started.
var ErrBaiduPairRoundLimit = fmt.Errorf("%w: Baidu paired round exceeds its transfer limits", ErrInvalid)

// baiduPairLocal describes custody-verified metadata only. A protected name
// can be a trash record or child folder, but is never a source for a transfer.
type baiduPairLocal struct {
	name, sum string
	size      int
	protected bool
}
type baiduPairPlan struct {
	upload  []baiduPairLocal
	imports []Entry
	kept    int
}

// uploadOnlyCatalog keeps the remote rows that share a name with a local
// file. A one-way upload task is not concerned with remote-only files: they
// are neither imported nor allowed to stop the round by exceeding the import
// limits. The kept count and every scope check see the same remote rows.
func uploadOnlyCatalog(remote Catalog, local []baiduPairLocal) Catalog {
	present := make(map[string]bool, len(local))
	for _, f := range local {
		present[baiduCompareKey(f.name)] = true
	}
	rows := make([]Entry, 0, len(remote.Entries))
	for _, row := range remote.Entries {
		if present[baiduCompareKey(row.Name)] {
			rows = append(rows, row)
		}
	}
	remote.Entries = rows
	return remote
}

// Plan from two complete scoped rosters. A file not visible in either roster
// is not globally absent. Revalidate both scopes and the exact candidate at
// commit; the plan alone is never permission to mutate. Protected and ambiguous
// names are left where they are. There is deliberately no deletion direction.
func planBaiduPair(local []baiduPairLocal, remote Catalog) (baiduPairPlan, error) {
	if remote.Coverage != AuthorizedSubset {
		return baiduPairPlan{}, ErrIncomplete
	}
	lNames := map[string]int{}
	rNames := map[string]int{}
	valid := func(name string) bool {
		return safeName(name) && strings.TrimSpace(name) == name && name != "." && name != ".." && !strings.ContainsAny(name, "/\\")
	}
	for _, f := range local {
		if !valid(f.name) {
			return baiduPairPlan{}, ErrInvalid
		}
		lNames[baiduCompareKey(f.name)]++
	}
	for _, f := range remote.Entries {
		if !valid(f.Name) {
			return baiduPairPlan{}, ErrIncomplete
		}
		rNames[baiduCompareKey(f.Name)]++
	}
	var out baiduPairPlan
	outBytes := 0
	for _, f := range local {
		key := baiduCompareKey(f.name)
		if lNames[key] != 1 || rNames[key] != 0 || f.protected {
			continue
		}
		if f.size <= 0 || !validBaiduUploadIdentity(f.name, f.sum) {
			return baiduPairPlan{}, ErrInvalid
		}
		if len(out.upload) >= 4 || f.size > BaiduUploadLimit-outBytes {
			return baiduPairPlan{}, ErrBaiduPairRoundLimit
		}
		out.upload = append(out.upload, f)
		outBytes += f.size
	}
	inBytes := int64(0)
	for _, f := range remote.Entries {
		key := baiduCompareKey(f.Name)
		if lNames[key] != 0 || rNames[key] != 1 {
			continue
		}
		if f.Kind != KindBinary {
			continue
		}
		if f.Bytes < 0 {
			return baiduPairPlan{}, ErrInvalid
		}
		if f.Bytes > 16<<20 || len(out.imports) >= 8 || inBytes+f.Bytes > 32<<20 {
			return baiduPairPlan{}, ErrBaiduPairRoundLimit
		}
		out.imports = append(out.imports, f)
		inBytes += f.Bytes
	}
	for k := range lNames {
		if rNames[k] != 0 {
			out.kept++
		}
	}
	slices.SortFunc(out.upload, func(a, b baiduPairLocal) int { return strings.Compare(a.name, b.name) })
	slices.SortFunc(out.imports, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
