package ddnscloudflare

// ValidateRecord checks a canonical fixed-origin record identity without I/O.
func ValidateRecord(r Record) error {
	if !validRecord(r) {
		return ErrInvalid
	}
	return nil
}

// ValidateContent checks canonical identity and family-correct content without I/O.
func ValidateContent(r Record, content string) error {
	if !validRecord(r) || !validContent(r, content) {
		return ErrInvalid
	}
	return nil
}
