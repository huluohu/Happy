package core

// ReadFormalContainerProfileInput reads only a bounded owner-private deployment
// input. It does not parse configuration, open state, authorize a session or
// attest that a container is safe. All filesystem checks are the existing local
// private-input checks; no alternate path or permission fallback is provided.
func ReadFormalContainerProfileInput(path string) ([]byte, error) {
	raw, err := readLocalPrivateInput(path, 16<<10)
	if err != nil {
		clear(raw)
		return nil, fail("formal_container_profile_unavailable")
	}
	return raw, nil
}
