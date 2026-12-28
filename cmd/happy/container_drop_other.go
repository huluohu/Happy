//go:build !linux

package main

// containerDropToServiceUser is unreachable outside Linux: the hook that
// calls it is gated on a Linux container deployment and never runs here.
func containerDropToServiceUser() error {
	return nil
}
