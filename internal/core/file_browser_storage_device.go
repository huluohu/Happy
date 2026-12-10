package core

import (
	"os"
	"reflect"
)

func privateFileDevice(info os.FileInfo) (uint64, bool) {
	v := reflect.ValueOf(info.Sys())
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0, false
	}
	d := v.FieldByName("Dev")
	if d.IsValid() && d.CanUint() {
		return d.Uint(), true
	}
	if d.IsValid() && d.CanInt() && d.Int() >= 0 {
		return uint64(d.Int()), true
	}
	return 0, false
}
