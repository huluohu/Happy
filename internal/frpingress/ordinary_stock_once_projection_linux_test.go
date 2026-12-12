// SPDX-License-Identifier: Apache-2.0

package frpingress

import (
	"errors"
	"net"
	"sync"
)

var errOwnedWorkStart = errors.New("managed visitor work did not start synchronously exactly once")

// startOwnedWork never transfers an endpoint selected by the hook. The hook
// may choose whether to admit the one start of this endpoint; a failed or
// ambiguous hook result aborts it before allowing the stream to settle.
func startOwnedWork(work net.Conn, admit func(net.Conn, func() error) error, start func() error) error {
	var mu sync.Mutex
	var started, finished, duplicate, returned bool
	var startErr error
	done := make(chan struct{})
	admitErr := admit(work, func() error {
		mu.Lock()
		if returned || started {
			if !returned {
				duplicate = true
			}
			mu.Unlock()
			return errOwnedWorkStart
		}
		started = true
		mu.Unlock()
		err := start()
		mu.Lock()
		startErr = err
		finished = true
		close(done)
		mu.Unlock()
		return err
	})
	mu.Lock()
	returned = true
	wait := started && !finished
	success := started && finished && !duplicate && admitErr == nil && startErr == nil
	mu.Unlock()
	if success {
		return nil
	}
	_ = work.Close()
	if wait {
		// Do not allow the visitor lease to finish while a write that was
		// entered before abort still owns the original logical endpoint.
		<-done
	}
	mu.Lock()
	err := errors.Join(errOwnedWorkStart, admitErr, startErr)
	mu.Unlock()
	return err
}
