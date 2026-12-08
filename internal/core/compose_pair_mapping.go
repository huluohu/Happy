package core

import (
	"encoding/json"
	"time"
)

const composeMappingSubdir = "certificate-exports"

type composeMappingPin struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type composeMappingDisk struct {
	Enrollment string            `json:"enrollment"`
	Name       string            `json:"name"`
	Pin        composeMappingPin `json:"pin"`
}

func (m *composeMappingDisk) UnmarshalJSON(raw []byte) error {
	type plain composeMappingDisk
	keys := []string{"enrollment", "name", "pin"}
	values, err := wolExactObject(raw, keys, keys)
	if err != nil {
		return fail("frontend_acme_control_invalid")
	}
	pinKeys := []string{"device", "inode"}
	if _, err := wolExactObject(values["pin"], pinKeys, pinKeys); err != nil || json.Unmarshal(raw, (*plain)(m)) != nil ||
		!frontendHex(m.Enrollment, 32) || !validComposeMappingName(m.Name) || m.Pin.Inode == 0 {
		return fail("frontend_acme_control_invalid")
	}
	return nil
}

func validComposeMappingName(s string) bool {
	if len(s) == 0 || len(s) > 48 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

type ComposeMappingCommand struct {
	Binding  string  `json:"binding"`
	Revision *uint64 `json:"revision"`
	Action   string  `json:"action"`
	Name     string  `json:"name,omitempty"`
	Review   string  `json:"review,omitempty"`
	Confirm  bool    `json:"confirm,omitempty"`
}

type ComposeMappingReview struct {
	Token     string    `json:"token"`
	Directory string    `json:"directory"`
	Remove    bool      `json:"remove"`
	Leaf      string    `json:"leafSHA256"`
	Expires   time.Time `json:"expires"`
}

type ComposeMappingReply struct {
	Renewal *FrontendPairRenewalStatus `json:"renewal"`
	Review  *ComposeMappingReview      `json:"review,omitempty"`
}

type composeMappingDraft struct {
	review         ComposeMappingReview
	owner          *principalAuthority
	binding, name  string
	actor, session string
	revision       uint64
	version        uint64
}
