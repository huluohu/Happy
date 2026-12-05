package filebrowser

// Only an explicit private opt-in caller can supply placement extensions.
// Both true encoded phases must fit before the admitted mutation reaches disk.
type placedPublicationDraft struct {
	intent, final     diskImage
	pending, terminal privateIndexExtension
	receipt           diskReceipt
}

func (s *Store) reservePlacementPhases(old diskImage, p preview, unknown diskReceipt, bind func(Plan, BlobID, diskReceipt, diskReceipt) (privateIndexExtension, privateIndexExtension, error)) (placedPublicationDraft, error) {
	refuse := func() (placedPublicationDraft, error) { return placedPublicationDraft{}, failure("files_capacity") }
	if p.plan.Operation != "publish" || p.plan.StageID == nil || old.Generation > MaxSafeInteger-2 {
		return refuse()
	}
	intent := cloneDisk(old)
	intent.Generation = old.Generation + 1
	intent.Intents = append(intent.Intents, diskIntent{unknown, p.blob, old.CatalogVersion + 1})
	final := cloneDisk(intent)
	final.Generation++
	final.CatalogVersion++
	final.Intents = []diskIntent{}
	terminal := unknown
	terminal.Receipt.Status = "committed"
	v := final.CatalogVersion
	terminal.Receipt.ResultVersion = &v
	final.Receipts = append(final.Receipts, terminal)
	i, _ := findStage(&final, *p.plan.StageID)
	if i < 0 {
		return refuse()
	}
	final.Stages = append(final.Stages[:i], final.Stages[i+1:]...)
	final.Records = append(final.Records, diskRecord{unknown.Owner, unknown.Epoch, p.blob, p.plan.After})
	pending, committed, err := bind(p.plan, p.blob, unknown, terminal)
	if err != nil || !pending.unresolved || committed.unresolved {
		return refuse()
	}
	for _, v := range []struct {
		d diskImage
		x privateIndexExtension
	}{{intent, pending}, {final, committed}} {
		raw, err := s.format.publish(v.d, v.x)
		if err != nil || len(raw) == 0 || len(raw) > MaxIndexBytes {
			return refuse()
		}
	}
	return placedPublicationDraft{intent, final, pending, committed, terminal}, nil
}
