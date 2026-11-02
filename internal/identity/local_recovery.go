package identity

import "slices"

// NewBookReserved uses an exact server-reserved ID and epoch. This immutable
// reducer grants no authority: the local controller must prove custody and
// consume its bound confirmation before persisting the result.
func NewBookReserved(first Account, verifier Verifier, id, epoch string) (Book, error) {
	if first.ID != "" || first.Revision != 0 || first.AuthVersion != 0 || first.Role != "owner" || first.Scoped || first.Disabled || first.Deleted || !validAccount(first) || !validID(id) || !validID(epoch) {
		return Book{}, identityError("identity_invalid")
	}
	first = copyAccount(first)
	first.ID = id
	first.Revision = 1
	first.AuthVersion = 1
	b := Book{data: &bookData{version: 1, epoch: epoch, records: []accountRecord{{first, verifier}}}}
	if !validBook(b.data) {
		return Book{}, identityError("identity_invalid")
	}
	return b, nil
}

// RecoverOwner replaces only an intact active unrestricted owner's verifier.
// Rotating the aggregate epoch invalidates every prior session and approval,
// including other accounts' proofs. Only the offline custody gateway may use
// this reducer as an operation; it is not a remote account-edit authority.
func (b Book) RecoverOwner(target string, expected uint64, verifier Verifier, epoch string) (Book, error) {
	if !validBook(b.data) || !validID(epoch) || epoch == b.data.epoch {
		return Book{}, identityError("identity_invalid")
	}
	if expected != b.data.version {
		return Book{}, identityError("identity_conflict")
	}
	if b.data.version == ^uint64(0) {
		return Book{}, identityError("identity_capacity")
	}
	index := -1
	for i, r := range b.data.records {
		a := r.account
		if a.ID == target && a.Role == "owner" && !a.Scoped && !a.Disabled && !a.Deleted {
			index = i
			break
		}
	}
	if index < 0 {
		return Book{}, identityError("recovery_owner_unavailable")
	}
	data := &bookData{version: b.data.version + 1, epoch: epoch, records: slices.Clone(b.data.records)}
	record := data.records[index]
	record.account = copyAccount(record.account)
	record.account.Revision++
	record.account.AuthVersion++
	record.verifier = verifier
	data.records[index] = record
	if !validBook(data) {
		return Book{}, identityError("identity_invalid")
	}
	return Book{data: data}, nil
}
