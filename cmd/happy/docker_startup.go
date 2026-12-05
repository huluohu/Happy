package main

import "errors"

// dockerDeploymentAdmission does not grant daemon authority or load credentials.
// Container installation is admitted only behind the existing explicit private
// management network's real socket-endpoint gate and the same fixed HTTPS origin.
// Native and container callers still need the operator-pinned Docker manager,
// enrolled exact owner, issued session, and fresh object-bound approval.
func dockerDeploymentAdmission(listen, bind, network, origin, tlsInput string, containerRequested bool) error {
	if containerRequested || bind != "" || network != "" {
		bad := errors.New("docker_container_management_required")
		if bind == "" || network == "" {
			return bad
		}
		if _, e := managementBindAddress(listen, bind); e != nil {
			return bad
		}
		if _, e := managementNetworkAdmission(network); e != nil {
			return bad
		}
	}
	if origin == "" || tlsInput == "" {
		return errors.New("docker_requires_management_https")
	}
	if _, e := managementNativeAuthority(listen, bind, network, origin, tlsInput, "", ""); e != nil {
		return errors.New("docker_deployment_invalid")
	}
	return nil
}
