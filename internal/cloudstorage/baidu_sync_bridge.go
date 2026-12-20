package cloudstorage

import (
	"context"
	"io"
	"net"
	"time"
)

// bridgeBaiduContainerSync exposes the already-admitted same-UID socket to
// a private, dedicated host helper. The first frame and its exact server
// acknowledgment must complete before any journal requests are passed.
func bridgeBaiduContainerSync(parent context.Context, c net.Conn, input io.ReadCloser, output io.Writer) error {
	cancellable, err := cancellableBaiduBridgeInput(input)
	if err != nil {
		_ = c.Close()
		_ = input.Close()
		return err
	}
	input = cancellable
	closeWire := func() {
		_ = c.Close()
		_ = input.Close()
	}
	stopParent := context.AfterFunc(parent, closeWire)
	defer stopParent()
	defer closeWire()
	setup, cancel := context.WithTimeout(parent, 6*time.Second)
	defer cancel()
	stopSetup := context.AfterFunc(setup, closeWire)
	defer stopSetup()
	deadline, _ := setup.Deadline()
	if setup.Err() != nil || c.SetDeadline(deadline) != nil {
		return ErrInvalid
	}
	raw, err := readBaiduEnrollmentFrame(input)
	if err != nil {
		return ErrInvalid
	}
	err = writeBaiduEnrollmentFrame(c, raw)
	clear(raw)
	if err != nil {
		return ErrProvider
	}
	header := make([]byte, len(baiduSyncJournalReady))
	if _, err := io.ReadFull(c, header); err != nil || string(header) != baiduSyncJournalReady ||
		!stopSetup() || setup.Err() != nil {
		return ErrProvider
	}
	if n, err := output.Write(header); n != len(header) || err != nil || c.SetDeadline(time.Time{}) != nil {
		return ErrProvider
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(c, input)
		_ = c.Close()
	}()
	_, err = io.Copy(output, c)
	closeWire()
	<-done
	if err != nil || parent.Err() != nil {
		return ErrProvider
	}
	return nil
}
