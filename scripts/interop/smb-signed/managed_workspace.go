package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cloudsoda/go-smb2"
)

// Hold an authenticated client tree open while a separate stock Samba client
// writes or the disposable fixture operator revokes a credential.
func checkManagedWorkspaceSession(addr, credential string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return errors.New("fixture requires loopback")
	}
	raw, err := os.ReadFile(credential)
	if err != nil {
		return err
	}
	defer clear(raw)
	var credentialFields struct{ Username, Password string }
	if err = json.Unmarshal(raw, &credentialFields); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	netConn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	defer netConn.Close()
	wire := &tap{Conn: netConn}
	dial := smb2.Dialer{Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: 0x0311},
		Initiator: &smb2.NTLMInitiator{User: credentialFields.Username, Password: credentialFields.Password}}
	session, err := dial.DialConn(ctx, wire, addr)
	if err != nil {
		return err
	}
	defer session.Logoff()
	share, err := session.WithContext(ctx).Mount("project-files")
	if err != nil {
		return err
	}
	defer share.Umount()
	want := []byte("native managed workbench upload bytes \x00\xa5")
	b, err := share.ReadFile("Archive.bin")
	if err != nil || !bytes.Equal(b, want) {
		return errors.New("reviewer could not read exact data")
	}
	wire.mu.Lock()
	signed := wire.required && wire.dialect == 0x0311 && wire.txSignedRead && wire.rxSignedRead
	wire.mu.Unlock()
	if !signed {
		return errors.New("required signed independent read not observed")
	}
	fmt.Println("signed session ready")
	var check string
	if _, err = fmt.Fscan(os.Stdin, &check); err != nil {
		return err
	}
	switch check {
	case "concurrent":
		b, err = share.ReadFile("Side.bin")
		if err != nil || !bytes.Equal(b, want) {
			return errors.New("reader failed to see the separate writer's newly committed bytes")
		}
		fmt.Println("existing signed reader saw another client's write")
	case "revoke":
		if _, err = share.ReadFile("Archive.bin"); err == nil {
			return errors.New("existing reviewer still has access after revocation")
		}
		fmt.Println("existing signed session closed")
	default:
		return errors.New("missing fixture signal")
	}
	return nil
}
