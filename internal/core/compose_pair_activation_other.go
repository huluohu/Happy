//go:build !linux

package core

func readComposeActivationPin(_ string) (composeActivationPin, error) {
	return composeActivationPin{}, fail("frontend_acme_control_invalid")
}
