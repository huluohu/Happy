package filebrowser

import "context"

// Open takes ownership only on success. It never initializes, repairs, retries
// accepted intents or manufactures a catalog from payload names.
func Open(storage Storage, storeID string) (*Store, error) {
	return openWithFormat(storage, storeID, legacyPrivateIndexFormat())
}

func openWithFormat(storage Storage, storeID string, format privateIndexFormat) (*Store, error) {
	return openWithFormatAndInventory(storage, storeID, format, true)
}

func openWithFormatAndInventory(storage Storage, storeID string, format privateIndexFormat, allowOrphans bool) (*Store, error) {
	return openWithFormatAndInventoryContext(context.Background(), storage, storeID, format, allowOrphans)
}

func openWithFormatAndInventoryContext(ctx context.Context, storage Storage, storeID string, format privateIndexFormat, allowOrphans bool) (*Store, error) {
	v, e := inspectWithFormat(ctx, storage, storeID, allowOrphans, format)
	if e != nil {
		return nil, failure("files_storage_unavailable")
	}
	nonce, e := newID("")
	if e != nil {
		return nil, e
	}
	lifetime, cancel := context.WithCancel(context.Background())
	d := v.validated.image
	s := &Store{storage: storage, format: format, extension: v.validated.extension.copy(), d: &d, identity: v.image.Identity, nonce: nonce, blocked: v.orphan || len(d.Intents) > 0 || v.validated.extension.unresolved, previews: map[string]*preview{}, pending: map[string]diskReceipt{}, transfers: map[string]*transfer{}, downloads: map[*Download]bool{}, tx: make(chan struct{}, 1), ctx: lifetime, cancel: cancel, closeDone: make(chan struct{})}
	if !s.blocked {
		for _, st := range d.Stages {
			if e = s.discard(st.Stage.ID, nil); e != nil {
				// A retained old stage that cannot complete cleanup, including
				// generation exhaustion, is not a healthy writable reopen.
				s.fence()
				break
			}
		}
	}
	s.wg.Add(1)
	go s.expiryLoop()
	return s, nil
}
