package identity

// RevokeSessions advances only the target's authentication version. Existing
// sessions/approvals resolve the prior version and immediately become invalid.
// It changes no password, role or object grant, and never removes an owner.
func (b Book) RevokeSessions(actorID, targetID string, expected uint64) (Book, error) {
	if !validBook(b.data) {
		return Book{}, identityError("identity_invalid")
	}
	actorIndex, targetIndex := -1, -1
	for i, r := range b.data.records {
		if r.account.ID == actorID && !r.account.Disabled && !r.account.Deleted {
			actorIndex = i
		}
		if r.account.ID == targetID && !r.account.Deleted {
			targetIndex = i
		}
	}
	if actorIndex < 0 {
		return Book{}, identityError("unauthorized")
	}
	actor := b.data.records[actorIndex].account
	if actor.ID != targetID && (actor.Role != "owner" || actor.Scoped) {
		return Book{}, identityError("forbidden")
	}
	if targetIndex < 0 {
		return Book{}, identityError("account_missing")
	}
	if expected != b.data.version {
		return Book{}, identityError("identity_conflict")
	}
	if b.data.version == ^uint64(0) {
		return Book{}, identityError("identity_capacity")
	}
	next := &bookData{version: b.data.version + 1, epoch: b.data.epoch, records: append([]accountRecord{}, b.data.records...)}
	record := next.records[targetIndex]
	record.account = copyAccount(record.account)
	record.account.Revision++
	record.account.AuthVersion++
	next.records[targetIndex] = record
	if !validBook(next) {
		return Book{}, identityError("identity_invalid")
	}
	return Book{data: next}, nil
}
