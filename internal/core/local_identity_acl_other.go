//go:build !darwin && !linux

package core

import "os"

func localDescriptorACL(*os.File) bool { return false }
