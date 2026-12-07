package core

// ManagedTLSReceiverStatus deliberately excludes the transfer grant. A scoped
// enrollment invitation is exported only by a separately confirmed action.
type ManagedTLSReceiverStatus struct {
	Phase             string `json:"phase"`
	Revision          uint64 `json:"revision"`
	Service           string `json:"service,omitempty"`
	Endpoint          string `json:"endpoint,omitempty"`
	SenderFingerprint string `json:"senderFingerprint,omitempty"`
	PreviousLeaf      string `json:"previousLeaf,omitempty"`
	Expires           string `json:"expires,omitempty"`
}

type ManagedTLSReceiverRequest struct {
	Action            string  `json:"action"`
	Revision          *uint64 `json:"revision"`
	Confirm           bool    `json:"confirm,omitempty"`
	Review            string  `json:"review,omitempty"`
	Endpoint          string  `json:"endpoint,omitempty"`
	Label             string  `json:"label,omitempty"`
	SenderCA          string  `json:"senderCA,omitempty"`
	SenderCertificate string  `json:"senderCertificate,omitempty"`
}

type ManagedTLSReceiverReply struct {
	Status     ManagedTLSReceiverStatus `json:"status"`
	Review     string                   `json:"review,omitempty"`
	Enrollment string                   `json:"enrollment,omitempty"`
}
