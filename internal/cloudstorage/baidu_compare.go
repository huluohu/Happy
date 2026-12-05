package cloudstorage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type BaiduCompareFile struct {
	Name string
	Data []byte
}

type BaiduCompareRow struct {
	Name         string `json:"name"`
	ExistingName string `json:"existingName,omitempty"`
	Result       string `json:"result"`
	Bytes        int    `json:"bytes"`
	SHA256       string `json:"sha256"`
}

type BaiduCompareResult struct {
	Source      string            `json:"source"`
	Destination string            `json:"destination"`
	Rows        []BaiduCompareRow `json:"rows"`
}

func baiduCompareKey(name string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFC.String(name)))
}

func compareBaiduCatalog(ctx context.Context, reader BinaryReader, local []BaiduCompareFile) ([]BaiduCompareRow, error) {
	if len(local) == 0 || len(local) > 8 {
		return nil, ErrInvalid
	}
	total := 0
	picked := map[string]bool{}
	for _, file := range local {
		key := baiduCompareKey(file.Name)
		if !safeName(file.Name) || len(file.Name) > 200 || file.Name == "." || file.Name == ".." ||
			strings.ContainsAny(file.Name, "/\\") || strings.TrimSpace(file.Name) != file.Name ||
			len(file.Data) > maxBinary || picked[key] {
			return nil, ErrInvalid
		}
		picked[key] = true
		total += len(file.Data)
		if total > 32<<20 {
			return nil, ErrInvalid
		}
	}
	scoped := func() (map[string][]Entry, error) {
		c, err := reader.List(ctx)
		if err != nil || c.Coverage != AuthorizedSubset {
			return nil, ErrIncomplete
		}
		out := make(map[string][]Entry, len(local))
		for _, item := range c.Entries {
			key := baiduCompareKey(item.Name)
			if picked[key] {
				out[key] = append(out[key], item)
			}
		}
		return out, nil
	}
	before, err := scoped()
	if err != nil {
		return nil, err
	}
	out := make([]BaiduCompareRow, 0, len(local))
	for _, f := range local {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h := sha256.Sum256(f.Data)
		row := BaiduCompareRow{Name: f.Name, Result: "not-visible", Bytes: len(f.Data), SHA256: hex.EncodeToString(h[:])}
		hits := before[baiduCompareKey(f.Name)]
		switch len(hits) {
		case 0:
			// Missing only from the authorized view, not a create permit.
		case 1:
			item := hits[0]
			row.ExistingName, row.Result = item.Name, "conflict"
			if item.Kind == KindBinary && item.Name == f.Name && item.Bytes == int64(len(f.Data)) {
				found, err := reader.Download(ctx, item.ID)
				switch {
				case err != nil || found.Entry != item:
					row.Result = "unverified"
				case bytes.Equal(found.Data, f.Data) && found.SHA256 == row.SHA256:
					row.Result = "equal"
				}
				clear(found.Data)
			}
		default:
			row.Result = "conflict"
		}
		out = append(out, row)
	}
	after, err := scoped()
	if err != nil {
		return nil, err
	}
	for i, f := range local {
		key := baiduCompareKey(f.Name)
		if !slices.Equal(before[key], after[key]) {
			out[i].Result, out[i].ExistingName = "unverified", ""
		}
	}
	return out, nil
}

func (c *BrowserConnection) CompareBaiduDirectory(ctx context.Context, owner, source string, local []BaiduCompareFile, check func(context.Context) error) (BaiduCompareResult, error) {
	if c.provider != "baidu" || check == nil || !safeName(source) || !c.archiveBusy.CompareAndSwap(false, true) {
		return BaiduCompareResult{}, ErrScope
	}
	defer c.archiveBusy.Store(false)
	var out BaiduCompareResult
	err := c.run(ctx, owner, func(ctx context.Context, r BinaryReader) error {
		reader, ok := r.(*BaiduApprovedCatalog)
		if !ok || check(ctx) != nil {
			return ErrScope
		}
		rows, e := compareBaiduCatalog(ctx, reader, local)
		if e != nil {
			return e
		}
		if check(ctx) != nil {
			return ErrScope
		}
		out = BaiduCompareResult{Source: source, Destination: reader.folder, Rows: rows}
		return nil
	})
	if err != nil {
		return BaiduCompareResult{}, err
	}
	return out, nil
}
