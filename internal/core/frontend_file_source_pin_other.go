//go:build !linux && !darwin

package core

// A platform without the qualified local ACL and device/inode observation
// must not mint persistent automatic source authority.
func frontendFileSourcePinOf(any) frontendFileSourcePin {
	return frontendFileSourcePin{}
}
