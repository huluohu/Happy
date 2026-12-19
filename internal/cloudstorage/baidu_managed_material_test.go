package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestBaiduManagedReadOnlyMaterial(t *testing.T) {
	const app = "owned-managed-app"
	const dir = "/approved"
	const cb = "http://127.0.0.1:8902/baidu/oauth"
	const keyText = "owned-fixture-key"
	const raw = `{"version":1,"clientId":"` + app + `","folder":"` + dir + `","callback":"` + cb + `"}`
	profile, key := []byte(raw), []byte(keyText+"\n")
	pin := func(raw []byte) string {
		h := sha256.Sum256(raw)
		return hex.EncodeToString(h[:])
	}
	p, err := DecodeBaiduManagedReadOnlyMaterial(profile, key, pin(profile), pin(key))
	if err != nil || p.ClientID != app || p.Folder != dir || p.Callback != cb || p.Secret != keyText ||
		strings.Contains(fmt.Sprintf("%v %#v", p, p), keyText) {
		t.Fatal("exact read-only material did not match the native directory profile")
	}
	reject := func(t *testing.T, profile, key []byte, profileSHA, keySHA string) {
		t.Helper()
		p, err := DecodeBaiduManagedReadOnlyMaterial(profile, key, profileSHA, keySHA)
		if err == nil || p != (BaiduManagedReadOnlyMaterial{}) || strings.Contains(err.Error(), keyText) {
			t.Fatal("unapproved material was not rejected privately")
		}
	}
	t.Run("material bytes must match both original pins", func(t *testing.T) {
		reject(t, append([]byte(raw), '\n'), key, pin(profile), pin(key))
		reject(t, profile, []byte(keyText), pin(profile), pin(key))
		reject(t, profile, key, pin(key), pin(profile))
		reject(t, profile, key, "", pin(key))
	})
	t.Run("incompatible registration or added authority", func(t *testing.T) {
		for _, body := range []string{
			strings.Replace(raw, cb, "https://127.0.0.1:8902/baidu/oauth", 1),
			strings.Replace(raw, cb, "http://localhost:8902/baidu/oauth", 1),
			strings.Replace(raw, cb, "http://127.0.0.1:8902/baidu/oauth?state=not-allowed", 1),
			strings.TrimSuffix(raw, "}") + `,"clientSecretFile":"/ignored"}`,
			strings.TrimSuffix(raw, "}") + `,"accessToken":"ignored"}`,
			strings.TrimSuffix(raw, "}") + `,"uploadJournalDirectory":null}`,
			strings.TrimSuffix(raw, "}") + `,"clientId":"duplicate"}`,
			strings.Replace(raw, `"clientId":`, `"ClientId":`, 1),
			raw + `{}`,
		} {
			mutated := []byte(body)
			reject(t, mutated, key, pin(mutated), pin(key))
		}
	})
}
