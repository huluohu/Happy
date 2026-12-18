//go:build !linux

package native

import "context"

func StartBaiduManaged(context.Context, ControllerHost) (Outcome, error) {
	return outcome("start", "refused", "native_platform_required"), ErrUnavailable
}

func StopBaiduManaged(context.Context, ControllerHost) (Outcome, error) {
	return outcome("stop", "refused", "native_platform_required"), ErrUnavailable
}
func SelectBaiduManaged(context.Context, ControllerHost) (Outcome, error) {
	return outcome("select-baidu-readonly", "refused", "native_platform_required"), ErrUnavailable
}
func DisableBaiduManaged(context.Context, ControllerHost) (Outcome, error) {
	return outcome("disable-baidu-readonly", "refused", "native_platform_required"), ErrUnavailable
}
func ReadBackBaiduManaged(context.Context, ControllerHost, string, string) (Outcome, error) {
	return outcome("reconcile-baidu-readonly", "refused", "native_platform_required"), ErrUnavailable
}

func ReviewBaiduManagedApproval(context.Context, ControllerHost, string, string) ([]byte, error) {
	return nil, ErrUnavailable
}

func ProvisionBaiduManagedApproval(context.Context, ControllerHost, []byte, string, string) (Outcome, error) {
	return outcome("provision-baidu-readonly", "refused", "native_platform_required"), ErrUnavailable
}
