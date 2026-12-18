package identity

import "slices"

// AdvanceRecoveredAuthorization preserves the account and library identifiers
// while retiring every pre-recovery account authorization revision. This pure
// reducer neither verifies custody nor writes or issues an authorization.
func (b Book) AdvanceRecoveredAuthorization() (Book, error) {
	if !validBook(b.data) || b.data.version == ^uint64(0) {
		return Book{}, identityError("recovery_identity_unavailable")
	}
	data := &bookData{version: b.data.version + 1, epoch: b.data.epoch, records: slices.Clone(b.data.records)}
	for i := range data.records {
		data.records[i].account.Revision++
		data.records[i].account.AuthVersion++
	}
	if !validBook(data) {
		return Book{}, identityError("recovery_identity_unavailable")
	}
	return Book{data: data}, nil
}
