//go:build !linux

package core

import "os"

const retainRegistrationStage = false

func (c *LocalIdentity) placeFolderRegistration(tmp string, _ *os.File) (bool, error) {
	if err := c.root.Link(tmp, ownedFolderRegistrationName); err != nil {
		return false, err
	}
	return true, c.root.Remove(tmp)
}
