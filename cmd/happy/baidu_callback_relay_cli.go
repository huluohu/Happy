package main

import (
	"context"
	"errors"
	"os/signal"
	"syscall"

	"happy.local/happy/internal/cloudstorage"
)

const baiduRelayCommand = "baidu-callback-relay"

func runBaiduRelay(args []string) error {
	if len(args) != 2 {
		return errors.New("baidu_callback_relay_expected_directory_and_callback")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return cloudstorage.RunBaiduCallbackRelay(ctx, args[0], args[1])
}
