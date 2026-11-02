package identity

// ApplyProfile permits only the resolved actor's display name. It does not grant
// account administration or change role/scopes/password/authentication version.
// The typed gateway separately requires fresh reauthentication and approval.
func (b Book) ApplyProfile(actorID string, expected uint64, displayName string) (Book, error) {
	if !validBook(b.data) {
		return Book{}, identityError("identity_invalid")
	}
	index := -1
	for i, record := range b.data.records {
		if record.account.ID == actorID && !record.account.Disabled && !record.account.Deleted {
			index = i
			break
		}
	}
	if index < 0 {
		return Book{}, identityError("unauthorized")
	}
	if expected != b.data.version {
		return Book{}, identityError("identity_conflict")
	}
	if b.data.version == ^uint64(0) {
		return Book{}, identityError("identity_capacity")
	}
	current := copyAccount(b.data.records[index].account)
	if current.DisplayName == displayName {
		return Book{}, identityError("identity_unchanged")
	}
	current.DisplayName = displayName
	current.Revision++
	if !validAccount(current) {
		return Book{}, identityError("identity_invalid")
	}
	next := &bookData{version: b.data.version + 1, epoch: b.data.epoch, records: append([]accountRecord{}, b.data.records...)}
	next.records[index] = accountRecord{account: current, verifier: b.data.records[index].verifier}
	if !validBook(next) {
		return Book{}, identityError("identity_invalid")
	}
	return Book{data: next}, nil
}
