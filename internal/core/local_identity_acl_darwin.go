//go:build darwin

package core

import (
	"encoding/binary"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The descriptor query follows the installed Darwin sys/attr.h and kauth.h ABI.
// No vendor implementation is copied. Only local APFS is qualified here.
func localDescriptorACL(file *os.File) bool {
	var fs syscall.Statfs_t
	if syscall.Fstatfs(int(file.Fd()), &fs) != nil {
		return false
	}
	name := []byte{}
	for _, v := range fs.Fstypename {
		if v == 0 {
			break
		}
		name = append(name, byte(v))
	}
	if string(name) != "apfs" {
		return false
	}
	attrs := struct {
		Count, Reserved                       uint16
		Common, Volume, Directory, File, Fork uint32
	}{Count: 5, Common: 0x00400000}
	var buf [4096]byte
	_, _, err := syscall.Syscall6(syscall.SYS_FGETATTRLIST, file.Fd(), uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	runtime.KeepAlive(file)
	runtime.KeepAlive(attrs)
	runtime.KeepAlive(buf)
	return err == 0 && localDarwinACL(buf[:])
}
func localDarwinACL(buf []byte) bool {
	if len(buf) < 12 {
		return false
	}
	total := int(binary.LittleEndian.Uint32(buf[:4]))
	if total < 12 || total > len(buf) {
		return false
	}
	offset := int(int32(binary.LittleEndian.Uint32(buf[4:8])))
	size := int(binary.LittleEndian.Uint32(buf[8:12]))
	if size == 0 {
		return total == 12
	}
	start := 4 + offset
	if start < 12 || size < 44 || start > total || size > total-start || start+size != total {
		return false
	}
	value := buf[start : start+size]
	if binary.LittleEndian.Uint32(value[:4]) != 0x012cc16d || binary.LittleEndian.Uint32(value[40:44]) != 0 {
		return false
	}
	count := binary.LittleEndian.Uint32(value[36:40])
	if count == ^uint32(0) {
		return size == 44
	}
	if count > 128 || size != 44+int(count)*24 {
		return false
	}
	for i := 0; i < int(count); i++ {
		flags := binary.LittleEndian.Uint32(value[44+i*24+16 : 44+i*24+20])
		if flags&0xf != 2 || flags&^uint32(0x1ff) != 0 {
			return false
		}
	}
	return true
}
