package core

import (
	"os"
	"time"
)

type NativeSMBSetupView struct {
	MigrationInterrupted bool                      `json:"migrationInterrupted,omitempty"`
	State                string                    `json:"state"`
	Revision             int                       `json:"revision"`
	Port                 int                       `json:"port"`
	Workspace            *NativeSMBWorkspaceReview `json:"workspace,omitempty"`
}

type NativeSMBSetupReview struct {
	Revision           int                       `json:"revision"`
	ReviewID           string                    `json:"reviewId"`
	Port               int                       `json:"port"`
	Expires            time.Time                 `json:"expires"`
	DedicatedMigration bool                      `json:"dedicatedMigration,omitempty"`
	Workspace          *NativeSMBWorkspaceReview `json:"workspace,omitempty"`
}

type NativeSMBWorkspaceReview struct {
	Name        string   `json:"name"`
	DirectoryID string   `json:"directoryId"`
	Writers     []string `json:"writers"`
}

// NativeSMBSavedSnapshot is consumed only by the native listener launcher.
// Its hosted management view never receives accounts or content.
type NativeSMBSavedSnapshot struct {
	Members   []SMBDirectoryMember
	Accounts  []NativeSMBSavedAccount
	Port      int
	Dedicated bool
	Workspace *NativeSMBSavedWorkspace
}

type NativeSMBSavedWorkspace struct {
	Name             string
	Root             *os.File
	Writers, Readers []NativeSMBSavedAccount
}

type NativeSMBSavedAccount struct {
	Username, Password string
}
