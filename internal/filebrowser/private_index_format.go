package filebrowser

import (
	"bytes"
	"encoding/json"
)

// privateIndexFormat is fixed by the unexported constructor, copied into the
// Store, and never selected by on-disk bytes or an API. A codec must return an
// independently validated private model. Only the legacy codec is supplied
// by production code. Future codecs do not receive storage or authority.
type privateIndexFormat struct {
	decode           func([]byte, string) (ValidatedImage, error)
	encode           func(diskImage) ([]byte, error)
	reserve          func(diskImage) ([]byte, error)
	initial          func(string) ([]byte, error)
	encodeExtension  func(diskImage, privateIndexExtension) ([]byte, error)
	reserveExtension func(diskImage, privateIndexExtension) ([]byte, error)
	retireStage      func(string, privateIndexExtension) (privateIndexExtension, error)
}

func legacyPrivateIndexFormat() privateIndexFormat {
	return privateIndexFormat{
		decode: ValidateImage,
		encode: encodeDisk,
		// The pessimistic reserve image may repeat receipt placeholders and
		// is not a valid persisted model. Measure only its serialized size.
		reserve: func(d diskImage) ([]byte, error) { return json.Marshal(d) },
		initial: InitialImage,
	}
}

func (f privateIndexFormat) complete() bool {
	return f.decode != nil && f.encode != nil && f.reserve != nil && f.initial != nil
}

// privateIndexExtension is format-owned and immutable after publication.
// Never enters legacy JSON, the public file model, or authority decisions.
type privateIndexExtension struct {
	payload    []byte
	unresolved bool
}

func (x privateIndexExtension) copy() privateIndexExtension {
	x.payload = bytes.Clone(x.payload)
	return x
}
func (f privateIndexFormat) publish(d diskImage, x privateIndexExtension) ([]byte, error) {
	if len(x.payload) == 0 && !x.unresolved {
		return f.encode(d)
	}
	if f.encodeExtension == nil || len(x.payload) == 0 {
		return nil, invalid()
	}
	return f.encodeExtension(d, x.copy())
}
func (f privateIndexFormat) measure(d diskImage, x privateIndexExtension) ([]byte, error) {
	if len(x.payload) == 0 && !x.unresolved {
		return f.reserve(d)
	}
	if f.reserveExtension == nil || len(x.payload) == 0 {
		return nil, invalid()
	}
	return f.reserveExtension(d, x.copy())
}
