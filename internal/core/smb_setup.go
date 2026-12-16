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
