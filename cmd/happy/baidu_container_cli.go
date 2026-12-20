package main

import (
	"context"
	"fmt"
	"os"
	"slices"
	"time"

	"happy.local/happy/internal/cloudstorage"
)

const baiduContainerEnrollmentCommand = "baidu-container-setup-in"
const baiduHostJournalCommand = "baidu-host-journal-in"
const baiduContainerSyncCommand = "baidu-container-sync-in"
const baiduContainerCallbackCommand = "baidu-container-callback-in"

func baiduContainerCLI(args []string) (bool, error) {
	if slices.Contains(args, baiduHostJournalCommand) {
		if len(args) != 1 || args[0] != baiduHostJournalCommand {
			return true, fmt.Errorf("baidu_host_journal_refused")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := cloudstorage.ServeBaiduHostJournalProcess(ctx, os.Stdin, os.Stdout); err != nil {
			return true, fmt.Errorf("baidu_host_journal_refused")
		}
		return true, nil
	}
	if slices.Contains(args, baiduContainerSyncCommand) {
		if len(args) != 1 || args[0] != baiduContainerSyncCommand {
			return true, fmt.Errorf("baidu_container_input_refused")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := cloudstorage.SubmitBaiduContainerSyncEnrollment(ctx, os.Stdin, os.Stdout); err != nil {
			return true, fmt.Errorf("baidu_container_input_refused")
		}
		return true, nil
	}
	enroll, callback := slices.Contains(args, baiduContainerEnrollmentCommand), slices.Contains(args, baiduContainerCallbackCommand)
	if !enroll && !callback {
		return false, nil
	}
	if enroll == callback || enroll && (len(args) != 1 || args[0] != baiduContainerEnrollmentCommand) ||
		callback && (len(args) != 2 || args[0] != baiduContainerCallbackCommand) {
		return true, fmt.Errorf("baidu_container_input_refused")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// This is an exclusive stdin-only process, never the service's stdin.
	stop := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stop()
	var err error
	if enroll {
		err = cloudstorage.SubmitBaiduContainerEnrollment(ctx, os.Stdin, os.Stdout)
	} else {
		err = cloudstorage.SubmitBaiduContainerCallback(ctx, args[1], os.Stdin, os.Stdout)
	}
	if err != nil {
		return true, fmt.Errorf("baidu_container_input_refused")
	}
	return true, nil
}
