package cloudstorage

import (
	"context"
	"errors"
	"slices"
)

var ErrBaiduRecoveryAccount = errors.New("baidu_recovery_account_unverified")
var ErrBaiduRecoveryGrant = errors.New("baidu_recovery_grant_unverified")

type BaiduFileDigest struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

func baiduVerifyKeys(files []BaiduFileDigest) (map[string]int, error) {
	if len(files) == 0 || len(files) > 8 {
		return nil, ErrInvalid
	}
	keys := make(map[string]int, len(files))
	var total int
	for i, file := range files {
		if !validBaiduUpload(file.Name, file.SHA256, file.Size) {
			return nil, ErrInvalid
		}
		total += file.Size
		if total > 64<<20 {
			return nil, ErrInvalid
		}
		key := baiduCompareKey(file.Name)
		if _, duplicate := keys[key]; duplicate {
			return nil, ErrInvalid
		}
		keys[key] = i
	}
	return keys, nil
}

// VerifyBaiduFiles checks up to eight selected local digests against the
// authorized directory. Both listings must describe the same requested rows;
// if any selected row changes, no result from that batch remains conclusive.
// It never alters an attempt journal or enables a write.
func (c *BrowserConnection) VerifyBaiduFiles(ctx context.Context, owner, expectedGrant string, files []BaiduFileDigest, live func() bool, pinned func(string, string) bool) ([]string, error) {
	keys, err := baiduVerifyKeys(files)
	if err != nil || c.provider != "baidu" || c.openDirectory == nil || live == nil || expectedGrant != "" && len(expectedGrant) != 43 {
		return nil, ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return nil, ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	results := make([]string, len(files))
	err = c.runForBaiduGrant(ctx, owner, expectedGrant, func(ctx context.Context, r BinaryReader) error {
		reader, ok := r.(*BaiduApprovedCatalog)
		if !ok || !live() {
			return ErrScope
		}
		// Recheck the live receipt before each catalog/metadata/body request,
		// including requests inside a single verified download.
		parent := ctx
		ctx = context.WithValue(ctx, baiduScheduledGuardKey{}, func() bool {
			return baiduScheduledAllowed(parent) && live()
		})
		checkAccount := func() error {
			if !baiduScheduledAllowed(ctx) {
				return ErrScope
			}
			if pinned == nil {
				return nil
			}
			key, err := reader.baiduAccountBinding(ctx, c.baiduDirectoryApp)
			if errors.Is(err, ErrBaiduGrant) {
				return err // runForBaiduGrant retires only the matching lease.
			}
			if err != nil || !live() || !pinned(reader.folder, key) {
				return ErrBaiduRecoveryAccount
			}
			return nil
		}
		if err := checkAccount(); err != nil {
			return err
		}
		list := func() ([][]Entry, error) {
			if ctx.Err() != nil || !live() {
				return nil, ErrScope
			}
			catalog, err := reader.List(ctx)
			if errors.Is(err, ErrBaiduGrant) {
				return nil, err
			}
			if err != nil || catalog.Coverage != AuthorizedSubset {
				return nil, ErrIncomplete
			}
			hits := make([][]Entry, len(files))
			for _, item := range catalog.Entries {
				if i, found := keys[baiduCompareKey(item.Name)]; found {
					hits[i] = append(hits[i], item)
				}
			}
			return hits, nil
		}
		before, err := list()
		if err != nil {
			return err
		}
		for i, file := range files {
			if ctx.Err() != nil || !live() {
				return ErrScope
			}
			result, err := baiduVerifyOne(ctx, reader, before[i], file)
			if err != nil {
				return err
			}
			results[i] = result
		}
		after, err := list()
		if err != nil {
			return err
		}
		if err := checkAccount(); err != nil {
			return err
		}
		if !slices.EqualFunc(before, after, slices.Equal[[]Entry]) {
			for i := range results {
				results[i] = "unverified"
			}
		}
		if ctx.Err() != nil || !live() {
			return ErrScope
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func baiduVerifyOne(ctx context.Context, reader *BaiduApprovedCatalog, hits []Entry, file BaiduFileDigest) (string, error) {
	if len(hits) == 0 {
		return "not-visible", nil
	}
	if len(hits) != 1 || hits[0].Name != file.Name || hits[0].Kind != KindBinary || hits[0].Bytes != int64(file.Size) {
		return "conflict", nil
	}
	got, err := downloadCatalogSelection(ctx, reader, hits[0])
	defer clear(got.Data)
	if errors.Is(err, ErrBaiduGrant) {
		return "", err
	}
	if err != nil || got.Entry != hits[0] {
		return "unverified", nil
	}
	if got.SHA256 == file.SHA256 {
		return "equal", nil
	}
	return "conflict", nil
}
