//go:build !darwin && !linux

package wolwire

func platformInterfaces() (InterfaceInventory, error) {
	return InterfaceInventory{}, errPlatformUnsupported
}
func openPlatformSocket(Target, [102]byte) (payloadSocket, error) { return nil, errPlatformUnsupported }
