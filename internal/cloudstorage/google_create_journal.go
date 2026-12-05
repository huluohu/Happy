//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type googleFileJournal struct {
	dir  string
	root *os.Root
}

func openGoogleCreateJournal(dir string) (googleCreateJournal, error) {
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return nil, errGoogleCreateReserved
	}
	return &googleFileJournal{dir, f.root}, nil
}
func (j *googleFileJournal) path(app, folder, name string) (string, error) {
	d, e := j.root.Stat(".")
	visible, v := os.Lstat(j.dir)
	if e != nil || v != nil || !os.SameFile(d, visible) || !privateDropboxFenceDir(d) || !privateDropboxFenceDir(visible) {
		return "", errGoogleCreateReserved
	}
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-google-create-v1", app, folder, baiduCompareKey(name)}, "\x00")))
	return fmt.Sprintf("google-%x.attempt", key), nil
}
func (j *googleFileJournal) reserveGoogle(app string, a googleCreateAttempt) error {
	if !(&GooglePickerCatalog{folder: a.Parent}).validGoogleAttempt(a) {
		return errGoogleCreateReserved
	}
	p, e := j.path(app, a.Parent, a.Name)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(a)
	if e != nil {
		return errGoogleCreateReserved
	}
	f, e := j.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errGoogleCreateReserved
	}
	n, w := f.Write(raw)
	s, c := f.Sync(), f.Close()
	if n != len(raw) || w != nil || s != nil || c != nil {
		return errGoogleCreateReserved
	}
	d, e := j.root.Open(".")
	if e != nil {
		return errGoogleCreateReserved
	}
	s, c = d.Sync(), d.Close()
	if s != nil || c != nil {
		return errGoogleCreateReserved
	}
	return nil
}
func (j *googleFileJournal) findGoogle(app, folder, name string) (googleCreateAttempt, error) {
	p, e := j.path(app, folder, name)
	if e != nil {
		return googleCreateAttempt{}, e
	}
	l, e := j.root.Lstat(p)
	if e != nil || !l.Mode().IsRegular() || l.Mode().Perm() != 0600 || l.Size() > 4096 || l.Size() <= 0 {
		return googleCreateAttempt{}, errGoogleCreateReserved
	}
	f, e := j.root.Open(p)
	if e != nil {
		return googleCreateAttempt{}, errGoogleCreateReserved
	}
	info, e := f.Stat()
	if e != nil || !os.SameFile(l, info) {
		f.Close()
		return googleCreateAttempt{}, errGoogleCreateReserved
	}
	var a googleCreateAttempt
	e = readJSON(&http.Response{StatusCode: 200, Body: f}, &a)
	if e != nil || !(&GooglePickerCatalog{folder: folder}).validGoogleAttempt(a) || baiduCompareKey(a.Name) != baiduCompareKey(name) {
		return googleCreateAttempt{}, errGoogleCreateReserved
	}
	return a, nil
}
