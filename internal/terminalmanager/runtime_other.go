//go:build !linux

package terminalmanager

import "context"

func New([]Profile, Limits) (*Manager, error) { return nil, ErrUnavailable }
func (*Manager) Start(context.Context, string, uint16, uint16) (*Session, error) {
	return nil, ErrUnavailable
}
func (*Manager) Close()                               {}
func (*Session) Read(context.Context) ([]byte, error) { return nil, ErrUnavailable }
func (*Session) Input([]byte) error                   { return ErrUnavailable }
func (*Session) Resize(uint16, uint16) error          { return ErrUnavailable }
func (*Session) Close()                               {}
func (*Session) Exited() bool                         { return true }

func (*Manager) Profiles() []Descriptor { return nil }
