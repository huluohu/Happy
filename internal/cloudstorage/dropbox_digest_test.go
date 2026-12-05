package cloudstorage

import (
	"bytes"
	"testing"
)

func TestDropboxContentHashUsesRawFourMiBBlockDigests(t *testing.T) {
	for _, x := range []struct {
		raw  []byte
		want string
	}{
		{nil, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{[]byte("abc"), "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"},
		{append(bytes.Repeat([]byte("a"), 4194304), []byte("last")...), "592c96a106a3389cebe9b324003aa71df969d4d113c5481f0f076553b9e6ec4e"},
	} {
		if got := dropboxContentHash(x.raw); got != x.want {
			t.Fatalf("%d bytes: want %s got %s", len(x.raw), x.want, got)
		}
	}
}
