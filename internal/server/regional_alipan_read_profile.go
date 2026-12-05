package server

import (
	"happy.local/happy/internal/cloudstorage"
	"happy.local/happy/internal/core"
)

// ConfigureAlipanOwnedReadProfile is boot-time only and never installs a
// provider writer. The owned origin and CA are fixed before any request.
func (s *Server) ConfigureAlipanOwnedReadProfile(path, data string) error {
	return s.configureAlipanOwnedProfile(path, data, false)
}
func (s *Server) ConfigureAlipanOwnedWriteProfile(path, data string) error {
	return s.configureAlipanOwnedProfile(path, data, true)
}
func (s *Server) configureAlipanOwnedProfile(path, data string, write bool) error {
	if !s.requireTLS || s.regionalStorage["alipan-reference"] != nil {
		return cloudstorage.ErrInvalid
	}
	load := core.LoadAlipanOwnedReadProfile
	if write {
		load = core.LoadAlipanOwnedWriteProfile
	}
	c, err := load(path, data, s.origin)
	if err != nil {
		return err
	}
	if s.regionalStorage == nil {
		s.regionalStorage = make(map[string]regionalStorageProvider)
	}
	s.regionalStorage["alipan-reference"] = c
	return nil
}
