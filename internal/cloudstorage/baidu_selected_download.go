package cloudstorage

import "context"

// DownloadBaiduSelection reads the same file row the owner chose in the
// directory view. Baidu does not provide a version in that listing; matching
// its ID, name and size is not a guarantee of historical content identity.
func (c *BrowserConnection) DownloadBaiduSelection(ctx context.Context, owner string, selected Entry) (out Download, err error) {
	if c.provider != "baidu" || selected.Kind != KindBinary || selected.Version != "" ||
		!safeName(selected.ID) || !safeName(selected.Name) || selected.Bytes < 0 || selected.Bytes > maxBinary {
		return Download{}, ErrInvalid
	}
	err = c.run(ctx, owner, func(ctx context.Context, reader BinaryReader) error {
		verifyRow := func() error {
			current, err := reader.List(ctx)
			if err != nil {
				return err
			}
			if current.Coverage != AuthorizedSubset {
				return ErrIncomplete
			}
			found := false
			for _, row := range current.Entries {
				if row.ID == selected.ID {
					if found || row != selected {
						return ErrScope
					}
					found = true
				}
			}
			if !found {
				return ErrScope
			}
			return nil
		}
		if err := verifyRow(); err != nil {
			return err
		}
		out, err = reader.Download(ctx, selected.ID)
		if err != nil {
			return err
		}
		if out.Entry != selected {
			return ErrIncomplete
		}
		// Per-ID metadata and the authorized directory listing are distinct
		// views. Do not release the body when the latter no longer confirms it.
		return verifyRow()
	})
	if err != nil {
		clear(out.Data)
		return Download{}, err
	}
	return out, nil
}
