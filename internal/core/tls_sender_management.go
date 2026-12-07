package core

type ManagedTLSSenderStatus struct {
	Phase               string `json:"phase"`
	Revision            uint64 `json:"revision"`
	Service             string `json:"service,omitempty"`
	Endpoint            string `json:"endpoint,omitempty"`
	ReceiverFingerprint string `json:"receiverFingerprint,omitempty"`
	PreviousLeaf        string `json:"previousLeaf,omitempty"`
	Expires             string `json:"expires,omitempty"`
}
type ManagedTLSSenderRequest struct {
	Action     string  `json:"action"`
	Revision   *uint64 `json:"revision"`
	Confirm    bool    `json:"confirm,omitempty"`
	Review     string  `json:"review,omitempty"`
	Invitation string  `json:"invitation,omitempty"`
}
type ManagedTLSSenderReply struct {
	Status            ManagedTLSSenderStatus `json:"status"`
	Review            string                 `json:"review,omitempty"`
	PublicCA          string                 `json:"publicCA,omitempty"`
	PublicCertificate string                 `json:"publicCertificate,omitempty"`
}
