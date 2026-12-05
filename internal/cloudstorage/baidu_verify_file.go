package cloudstorage

import (
	"context"
	"slices"
)

// VerifyBaiduFile compares one local digest with the authorized remote view.
// It does not consult or alter an attempt journal, prove which upload created
// a file, treat an unseen file as absent, or enable another write.
func (c *BrowserConnection) VerifyBaiduFile(ctx context.Context, owner, name, digest string, size int, live func() bool) (string, error) {
	if c.provider != "baidu" || c.openDirectory == nil || live == nil || !validBaiduUpload(name, digest, size) {
		return "", ErrInvalid
	}
	if !c.archiveBusy.CompareAndSwap(false, true) {
		return "", ErrIncomplete
	}
	defer c.archiveBusy.Store(false)
	result := "unverified"
	err := c.run(ctx, owner, func(ctx context.Context, r BinaryReader) error {
		reader, ok := r.(*BaiduApprovedCatalog)
		if !ok || !live() {
			return ErrScope
		}
		key := baiduCompareKey(name)
		list := func() ([]Entry, error) {
			if ctx.Err() != nil || !live() {
				return nil, ErrScope
			}
			catalog, err := reader.List(ctx)
			if err != nil || catalog.Coverage != AuthorizedSubset {
				return nil, ErrIncomplete
			}
			var hits []Entry
			for _, item := range catalog.Entries {
				if baiduCompareKey(item.Name) == key {
					hits = append(hits, item)
				}
			}
			return hits, nil
		}
		before, e := list()
		if e != nil {
			return e
		}
		switch {
		case len(before) == 0:
			result = "not-visible"
		case len(before) != 1 || before[0].Name != name || before[0].Kind != KindBinary || before[0].Bytes != int64(size):
			result = "conflict"
		default:
			if ctx.Err() != nil || !live() {
				return ErrScope
			}
			got, e := reader.Download(ctx, before[0].ID)
			defer clear(got.Data)
			if e == nil && got.Entry == before[0] {
				if got.SHA256 == digest {
					result = "equal"
				} else {
					result = "conflict"
				}
			}
		}
		after, e := list()
		if e != nil {
			return e
		}
		if !slices.Equal(before, after) {
			result = "unverified"
		}
		if ctx.Err() != nil || !live() {
			return ErrScope
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return result, nil
}
