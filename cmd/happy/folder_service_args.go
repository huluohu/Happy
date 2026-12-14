package main

import (
	"flag"
	"strings"
)

// Go flags stop at the first positional argument or "--", accept repeated
// strings and can consume an option as another flag's value. Never let an
// explicit service storage choice silently disappear or be replaced.
func validServiceFolderMountArgs(fs *flag.FlagSet, args []string) bool {
	if fs.NArg() != 0 {
		return false
	}
	data, root := 0, 0
	for _, arg := range args {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-data", "--data":
			data++
		case "-require-enrolled-media-root", "--require-enrolled-media-root":
			root++
		}
	}
	if data > 1 || root > 1 {
		return false
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "data":
			data--
		case "require-enrolled-media-root":
			root--
		}
	})
	return data == 0 && root == 0
}
