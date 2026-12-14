package native

import (
	"context"
	"errors"
	"io"
	"path"
	"reflect"
	"time"
)

// A point-in-time check only. Never compute a key digest in the controller;
// only the verified service-account product reads the private contents.
type ManagementTLSCheck struct {
	Operation string `json:"operation"`
	Status    string `json:"status"`
	Code      string `json:"code,omitempty"`
}

type tlsCustodyReader interface {
	inspectProductAsService(context.Context, Release, Owner, []string, int) ([]byte, error)
}

func stoppedTLSInputs(c *ownedCustody, lease io.Closer) (ids [2]ObjectIdentity, err error) {
	if err = checkRegistrationLease(c, lease); err != nil {
		return ids, err
	}
	for i, name := range []string{"management-tls.json", "management-ca.pem"} {
		id, e := c.fs.Stat(path.Join(c.paths.Data, name))
		if e != nil || id.Size <= 0 || id.Size > [2]int64{96 << 10, 64 << 10}[i] || validateObject(id, c.owner.UID, c.owner.GID, 0600, "file", c.state.identity.Device, false) != nil {
			return ids, ErrUnavailable
		}
		ids[i] = id
	}
	return ids, checkRegistrationLease(c, lease)
}

func CheckManagementTLS(ctx context.Context, h ControllerHost) (out ManagementTLSCheck, err error) {
	out = ManagementTLSCheck{Operation: "check-management-tls", Status: "refused", Code: "stopped_install_required"}
	defer func() {
		if err != nil {
			out.Status = "refused"
			if errors.Is(err, ErrOutcomeUnknown) {
				out.Status = "unknown"
				out.Code = "observation_uncertain"
			}
		}
	}()
	reader, ok := h.(tlsCustodyReader)
	if !ok {
		return out, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	custody, start, receipt, gate, release, e := openEstablished(ctx, h)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(custody.Close())) }()
	c, ok := custody.(*ownedCustody)
	if !ok || validateStoppedObservation(start) != nil {
		return out, ErrUnavailable
	}
	lease, locked, e := lockStopped(ctx, h, c)
	if e != nil {
		return out, e
	}
	defer func() { err = errors.Join(err, uncertainOutcome(lease.Close())) }()
	if !reflect.DeepEqual(locked, start) {
		return out, ErrUnavailable
	}
	out.Code = "private_tls_inputs_required"
	first, e := stoppedTLSInputs(c, lease)
	if e != nil {
		return out, e
	}
	for i := 0; i < 2; i++ {
		out.Code = "tls_check_unavailable"
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		raw, e := reader.inspectProductAsService(ctx, release, receipt.Owner, []string{"--native-management-tls-check-v1"}, 64)
		if e != nil || string(raw) != "happy-native-management-tls-v1:verified\n" {
			return out, ErrUnavailable
		}
		out.Code = "observation_changed"
		if e = noPending(c); e != nil {
			return out, e
		}
		current, a, _, e := established(c, receipt.Owner)
		if e != nil || current != receipt || a != gate {
			return out, errors.Join(e, ErrUnavailable)
		}
		after, e := h.Observe(ctx)
		if e != nil || !reflect.DeepEqual(after, start) {
			return out, errors.Join(e, ErrUnavailable)
		}
		latest, e := stoppedTLSInputs(c, lease)
		if e != nil || first != latest || ctx.Err() != nil {
			return out, errors.Join(e, ctx.Err(), ErrUnavailable)
		}
	}
	out.Status = "verified"
	out.Code = ""
	return out, nil
}
