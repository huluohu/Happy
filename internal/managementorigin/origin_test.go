package managementorigin

import "testing"

func TestManagementOriginRequiresNativeUnprivilegedPort(t *testing.T) {
	for _, origin := range []string{"https://manage.test:443", "https://manage.test:1", "https://manage.test:1023"} {
		if _, err := Parse(origin); err == nil {
			t.Errorf("accepted unsupported native authority %q", origin)
		}
	}
	for _, origin := range []string{"https://manage.test:1024", "https://manage.test:8443", "https://127.0.0.1:16666"} {
		u, err := Parse(origin)
		if err != nil || u.String() != origin {
			t.Errorf("rejected exact native authority %q: %v", origin, err)
		}
	}
}
