package main

import "errors"

const ordinaryHostApproveCommand = "frp-ordinary-approve"

var errOrdinaryHostGrant = errors.New("frp_ordinary_host_grant_unavailable")
