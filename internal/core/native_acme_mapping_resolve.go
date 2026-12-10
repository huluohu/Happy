package core

// NativeACMEMappedPair names one immutable published generation. It is not
// proof that a consumer has loaded it or a lease preventing operator cleanup.
type NativeACMEMappedPair struct {
	Host       string `json:"host"`
	LeafSHA256 string `json:"leafSHA256"`
	Fullchain  string `json:"fullchain"`
	PrivateKey string `json:"privateKey"`
}
