package native

import "path"

func releaseObjectMode(releases, name, kind string) uint32 {
	if kind == "directory" || (path.Dir(path.Dir(name)) == releases && (path.Base(name) == "happy" || path.Base(name) == "happy-native")) {
		return 0755
	}
	return 0644
}
