package cloudstorage

import (
	"bytes"
	"context"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	dropboxFillEqual           = "equal"
	dropboxFillConflict        = "conflict"
	dropboxFillCreateCandidate = "conditional-create"
)

type dropboxLocalFillFile struct {
	Name  string
	Bytes []byte
}
type dropboxFillDecision struct {
	Name         string
	ExistingName string
	Result       string
}

func dropboxFoldName(name string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(name)))
}
func safeDropboxFillName(name string) bool {
	return safeName(name) && strings.TrimSpace(name) == name && !strings.ContainsAny(name, "/\\") && name != "." && name != ".."
}

// previewDropboxFill is read-only. A path not present in the authorized
// snapshot is only eligible for a provider-fenced create after explicit review;
// it is never presented as proof of global absence.
func (c *DropboxCatalog) previewDropboxFill(ctx context.Context, local []dropboxLocalFillFile) ([]dropboxFillDecision, error) {
	if len(local) == 0 || len(local) > 8 {
		return nil, ErrInvalid
	}
	picked := map[string]bool{}
	total := 0
	for _, item := range local {
		if !safeDropboxFillName(item.Name) || len(item.Bytes) > maxBinary {
			return nil, ErrInvalid
		}
		name := dropboxFoldName(item.Name)
		if picked[name] {
			return nil, ErrInvalid
		}
		picked[name] = true
		total += len(item.Bytes)
		if total > 32<<20 {
			return nil, ErrInvalid
		}
	}
	snapshot, e := c.List(ctx)
	if e != nil || snapshot.Coverage != AuthorizedSubset {
		return nil, ErrIncomplete
	}
	observed := map[string]Entry{}
	for _, item := range snapshot.Entries {
		key := dropboxFoldName(item.Name)
		if _, ok := observed[key]; ok {
			return nil, ErrIncomplete
		}
		observed[key] = item
	}
	plan := make([]dropboxFillDecision, 0, len(local))
	for _, item := range local {
		out := dropboxFillDecision{Name: item.Name, Result: dropboxFillCreateCandidate}
		if hit, ok := observed[dropboxFoldName(item.Name)]; ok {
			out.ExistingName = hit.Name
			out.Result = dropboxFillConflict
			if hit.Kind == KindBinary && hit.Bytes == int64(len(item.Bytes)) {
				read, e := c.Download(ctx, hit.ID)
				if e != nil || read.Entry != hit {
					return nil, ErrIncomplete
				}
				if bytes.Equal(read.Data, item.Bytes) {
					out.Result = dropboxFillEqual
				}
			}
		}
		plan = append(plan, out)
	}
	return plan, nil
}
