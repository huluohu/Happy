package server

import (
	"encoding/base64"
	"happy.local/happy/internal/core"
	"strings"
)

// Explicit formats prevent binary DER from passing through a Unicode string.
// Exactly one non-null format is accepted; legacy PEM byte identity is retained.
type certificateInput struct {
	PEM *string `json:"pem"`
	DER *string `json:"der"`
}

func (input certificateInput) material() ([]byte, bool, error) {
	if (input.PEM == nil) == (input.DER == nil) {
		return nil, false, &core.Error{Code: "invalid_input"}
	}
	if input.PEM != nil {
		return []byte(*input.PEM), false, nil
	}
	const maxEncoded = 21848 // base64.StdEncoding.EncodedLen(16KiB).
	if len(*input.DER) == 0 || len(*input.DER) > maxEncoded {
		return nil, true, &core.Error{Code: "certificate_limit"}
	}
	if strings.ContainsAny(*input.DER, " \t\r\n") {
		return nil, true, &core.Error{Code: "certificate_invalid"}
	}
	data, e := base64.StdEncoding.Strict().DecodeString(*input.DER)
	if e != nil {
		return nil, true, &core.Error{Code: "certificate_invalid"}
	}
	if len(data) > 16384 {
		return nil, true, &core.Error{Code: "certificate_limit"}
	}
	return data, true, nil
}
