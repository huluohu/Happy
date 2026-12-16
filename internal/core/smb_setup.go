package core

import "time"

type NativeSMBSetupView struct {
	State    string `json:"state"`
	Revision int    `json:"revision"`
	Port     int    `json:"port"`
}

type NativeSMBSetupReview struct {
	Revision int       `json:"revision"`
	ReviewID string    `json:"reviewId"`
	Port     int       `json:"port"`
	Expires  time.Time `json:"expires"`
}

// NativeSMBSavedSnapshot is consumed only by the native listener launcher.
// Its hosted management view never receives accounts or content.
type NativeSMBSavedSnapshot struct {
	Members   []SMBDirectoryMember
	Accounts  []NativeSMBSavedAccount
	Port      int
	Dedicated bool
}

type NativeSMBSavedAccount struct {
	Username, Password string
}
