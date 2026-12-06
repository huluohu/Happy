//go:build !linux

package main

import "errors"

func baiduComposeDataFingerprint(string) (string, error) {
	return "", errors.New("baidu_compose_data_fingerprint_unavailable")
}
