//go:build !linux && !darwin

package main

import "errors"

func readManagementPublicCA(string) ([]byte, error) {
	return nil, errors.New("public_ca_platform_unavailable")
}
