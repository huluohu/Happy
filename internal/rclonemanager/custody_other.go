//go:build !linux

package rclonemanager

import "os"

func lockRoot(string) (*os.File, error) { return nil, ErrUnavailable }
func unlockRoot(*os.File) error         { return nil }

func ownedByProcess(os.FileInfo) bool { return false }

func trustedBinaryOwner(os.FileInfo) bool { return false }
