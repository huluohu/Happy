//go:build !linux

package core

import "os"

const retainRegistrationStage = false

func (*LocalIdentity) folderRegistrationStagesClear(string) bool { return true }

func (c *LocalIdentity) placeFolderRegistration(tmp string, _ *os.File) (bool, error) {
	if err := c.root.Link(tmp, ownedFolderRegistrationName); err != nil {
		return false, err
	}
	return true, c.root.Remove(tmp)
}

// InspectFolderEnrollment has no verified read-only lock on this platform.
func InspectFolderEnrollment(string) string { return "unverified" }
