package cloudstorage

import (
	"context"
	"errors"
	"slices"
)

var ErrBaiduRosterChanged = errors.New("baidu directory listing changed during recheck")

// Baidu's offset list does not bind its pages to a snapshot. A second bounded
// reading catches a shifting page without using either result for an absence
// decision. Matching listings are not a remote compare-and-set: callers must
// still use the conservative create/insert-only commit guards.
func stableBaiduRoster(ctx context.Context, reader CatalogReader) (Catalog, error) {
	if ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	first, err := reader.List(ctx)
	if err != nil {
		return Catalog{}, err
	}
	if first.Coverage != AuthorizedSubset {
		return Catalog{}, ErrIncomplete
	}
	last, err := reader.List(ctx)
	if err != nil {
		return Catalog{}, err
	}
	if ctx.Err() != nil {
		return Catalog{}, ErrScope
	}
	if last.Coverage != AuthorizedSubset || !slices.Equal(first.Entries, last.Entries) {
		return Catalog{}, ErrBaiduRosterChanged
	}
	return last, nil
}
