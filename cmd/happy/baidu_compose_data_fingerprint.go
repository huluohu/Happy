package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"
)

const baiduDataFingerprintCommand = "baidu-compose-data-fingerprint"

func runBaiduDataFingerprint(args []string, out io.Writer) error {
	if len(args) != 1 || runtime.GOOS != "linux" {
		return errors.New("baidu_compose_data_fingerprint_requires_linux_and_volume_path")
	}
	v, err := baiduComposeDataFingerprint(args[0])
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, v)
	return err
}
