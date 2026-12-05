package main

import (
	"context"
	"errors"
	"log"
	"time"

	"happy.local/happy/internal/core"
)

// watchNativeACMERenewal checks only local durable outcome state. Contention
// and incomplete results may clear; replaced or expired policy cannot.
func watchNativeACMERenewal(ctx context.Context, selected *core.NativeACMERenewalWatch, tls *core.ManagementTLS) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
			changed, err := selected.Try(attempt, tls)
			cancel()
			if err == nil {
				if changed {
					log.Print("Activated the sealed ACME management certificate without restarting.")
				}
				return
			}
			if errors.Is(err, core.ErrNativeACMEApprovalChanged) {
				log.Print("Native ACME recovery watch stopped because its approval expired or changed.")
				return
			}
		}
	}
}
