package core

import "os"

func (c *LocalIdentity) syncDirectory() error {
	dir, e := c.root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	return dir.Sync()
}

// Only fixed private transaction destinations are admitted. Root confinement
// and exclusive custody apply throughout; no caller-supplied output path.
func (c *LocalIdentity) atomicWrite(name string, raw []byte) error {
	prefix := "state"
	if name == localJournalName {
		prefix = "journal"
	}
	if name == "state.json.identity-required" {
		prefix = "marker"
	}
	if (name != "state.json" && name != localJournalName && name != "state.json.identity-required") || len(raw) > stateMaxBytes+8192 || name == "state.json.identity-required" && string(raw) != identityMarker {
		return fail("local_file_unsafe")
	}
	temporary := ".identity-" + NewID()
	f, e := c.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer c.root.Remove(temporary)
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !localPrivateFile(f, info) {
		return fail("local_file_unsafe")
	}
	if e = c.checkpoint(prefix + ".created"); e != nil {
		return e
	}
	if _, e = f.Write(raw); e == nil {
		e = c.checkpoint(prefix + ".before-file-sync")
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Close()
	}
	if e != nil {
		return e
	}
	if e = c.checkpoint(prefix + ".before-rename"); e != nil {
		return e
	}
	if e = c.root.Rename(temporary, name); e != nil {
		return e
	}
	if e = c.checkpoint(prefix + ".after-rename"); e != nil {
		return e
	}
	if e = c.checkpoint(prefix + ".before-directory-sync"); e != nil {
		return e
	}
	return c.syncDirectory()
}
