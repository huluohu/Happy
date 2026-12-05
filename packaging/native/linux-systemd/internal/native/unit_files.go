package native

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

func scanUnitLinks(root *os.Root, dir string, depth int, check func(string, string) error) error {
	budget := 10000
	return scanUnitLinksBounded(root, dir, depth, check, &budget)
}
func scanUnitLinksBounded(root *os.Root, dir string, depth int, check func(string, string) error, budget *int) error {
	if depth > 1 {
		return errors.New("unit_directory_depth")
	}
	d, e := root.Open(dir)
	if e != nil {
		return e
	}
	entries, e := d.ReadDir(8193)
	d.Close()
	if e != nil && e != io.EOF {
		return e
	}
	if len(entries) > 8192 {
		return errors.New("unit_directory_limit")
	}
	for _, entry := range entries {
		*budget--
		if *budget < 0 {
			return errors.New("unit_tree_entry_limit")
		}
		name := path.Join(dir, entry.Name())
		info, e := root.Lstat(name)
		if e != nil {
			return e
		}
		if entry.Name() == "happy.service.d" || entry.Name() == "service.d" {
			return errors.New("foreign_dropin_directory")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if strings.HasSuffix(entry.Name(), ".wants") || strings.HasSuffix(entry.Name(), ".requires") || strings.HasSuffix(entry.Name(), ".upholds") {
				return errors.New("symlinked_unit_relationship_directory")
			}
			target, e := root.Readlink(name)
			if e != nil {
				return e
			}
			if entry.Name() == "happy.service" || path.Base(target) == "happy.service" || strings.Contains(target, "/happy.service/") {
				if e = check(name, target); e != nil {
					return e
				}
			}
			continue
		}
		if info.IsDir() {
			if entry.Name() == "happy.service.d" {
				return errors.New("foreign_dropin_directory")
			}
			if strings.HasSuffix(entry.Name(), ".wants") || strings.HasSuffix(entry.Name(), ".requires") || strings.HasSuffix(entry.Name(), ".upholds") {
				if e = scanUnitLinksBounded(root, name, depth+1, check, budget); e != nil {
					return e
				}
			}
			continue
		}
		if entry.Name() == "happy.service" {
			if e = check(name, ""); e != nil {
				return e
			}
		}
	}
	return nil
}
