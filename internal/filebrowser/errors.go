package filebrowser

import "errors"

// Error is the sanitized operational boundary. It deliberately retains no OS
// error, filename, path, identity or execute evidence in its string.
type Error struct{ Code string }

func moduleCode(code string) string {
	switch code {
	case "files_invalid", "files_forbidden", "files_not_found", "files_method", "files_conflict", "files_name_conflict", "files_expired", "files_size", "files_media", "files_range", "files_capacity", "files_busy", "files_storage_unavailable", "files_storage_read_only", "files_storage_uncertain":
		return code
	}
	return "files_storage_unavailable"
}
func (e *Error) Error() string {
	if e == nil {
		return "files_storage_unavailable"
	}
	return moduleCode(e.Code)
}
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Error()
	}
	return "files_storage_unavailable"
}
func failure(code string) error { return &Error{Code: code} }
