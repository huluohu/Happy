package acmeissuer

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestRecoveryClosedDecodeWrappersMatchOriginalValidation(t *testing.T) {
	o := recoverySeed()
	raw, _ := json.Marshal(o)
	for _, b := range [][]byte{raw, []byte(`null`), []byte(`{}`), append(append([]byte(nil), raw[:len(raw)-1]...), []byte(`,"Extra":1}`)...), append(raw, []byte(`{}`)...)} {
		old, e := decodeRecoveryOrigin(b)
		got, ge := DecodeRecoveryOrigin(b)
		if (e == nil) != (ge == nil) || e == nil && !reflect.DeepEqual(old, got) {
			t.Fatal("origin wrapper weakened original")
		}
	}
	h := RecoveryHistory{Origin: o, Steps: []RecoveryCheckpoint{}}
	good, _ := json.Marshal(h)
	h.Steps = []RecoveryCheckpoint{{Phase: "order-observed", OrderURL: o.NonceURL}}
	role, _ := json.Marshal(h)
	for _, b := range [][]byte{good, role, []byte(`null`), []byte(`{}`), append(good, []byte(`[]`)...)} {
		var old RecoveryHistory
		valid := recoveryCanonical(b, &old) && validateRecoveryHistory(old) == nil
		got, e := DecodeRecoveryHistory(b)
		if valid != (e == nil) || valid && !reflect.DeepEqual(old, got) {
			t.Fatal("history wrapper weakened closed/order/role checks")
		}
	}
}
