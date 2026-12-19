package cloudstorage

import "context"

// DownloadBaiduSelection reads the same file row the owner chose in the
// directory view. When the provider supplies no digest, only ID, name and
// size can be matched to that original list, not historical content.
func (c *BrowserConnection) DownloadBaiduSelection(ctx context.Context, owner string, selected Entry) (Download, error) {
	if c.provider != "baidu" || !validBaiduDownloadRow(selected) {
		return Download{}, ErrInvalid
	}
	return c.downloadBaiduRow(ctx, owner, selected.ID, &selected)
}

// DownloadBaiduSelectionReviewed first selects the original directory
// lease, then performs the same complete selected-row verification.
func (c *BrowserConnection) DownloadBaiduSelectionReviewed(ctx context.Context, owner, grant string, selected Entry) (Download, error) {
	if !c.isBaiduDirectoryReview(grant) {
		return Download{}, ErrBaiduRecoveryGrant
	}
	if !validBaiduDownloadRow(selected) {
		return Download{}, ErrInvalid
	}
	return c.downloadBaiduRowForGrant(ctx, owner, selected.ID, &selected, grant)
}

func validBaiduDownloadRow(row Entry) bool {
	return row.Kind == KindBinary && validBaiduCatalogVersion(row.Version) && safeName(row.ID) &&
		safeName(row.Name) && row.Bytes >= 0 && row.Bytes <= maxBinary
}

// The ID-only endpoint stays compatible, but must pin the first unique
// authorized row and confirm it again before releasing the attachment.
func (c *BrowserConnection) downloadBaiduRow(ctx context.Context, owner, id string, selected *Entry) (Download, error) {
	return c.downloadBaiduRowForGrant(ctx, owner, id, selected, "")
}

func (c *BrowserConnection) downloadBaiduRowForGrant(ctx context.Context, owner, id string, selected *Entry, grant string) (out Download, err error) {
	if !safeName(id) {
		return Download{}, ErrInvalid
	}
	err = c.runForBaiduGrant(ctx, owner, grant, func(ctx context.Context, reader BinaryReader) error {
		findRow := func() (Entry, error) {
			current, err := reader.List(ctx)
			if err != nil {
				return Entry{}, err
			}
			if current.Coverage != AuthorizedSubset {
				return Entry{}, ErrIncomplete
			}
			var found Entry
			for _, row := range current.Entries {
				if row.ID == id {
					if found.ID != "" || !validBaiduDownloadRow(row) {
						return Entry{}, ErrScope
					}
					found = row
				}
			}
			if found.ID == "" {
				return Entry{}, ErrScope
			}
			return found, nil
		}
		before, err := findRow()
		if err != nil {
			return err
		}
		if selected != nil && before != *selected {
			return ErrScope
		}
		out, err = downloadCatalogSelection(ctx, reader, before)
		if err != nil {
			return err
		}
		if out.Entry != before {
			return ErrIncomplete
		}
		// Per-ID metadata and the authorized directory listing are distinct
		// views. Do not release the body when the latter no longer confirms it.
		after, err := findRow()
		if err != nil {
			return err
		}
		if after != before {
			return ErrScope
		}
		return nil
	})
	if err != nil {
		clear(out.Data)
		return Download{}, err
	}
	return out, nil
}
