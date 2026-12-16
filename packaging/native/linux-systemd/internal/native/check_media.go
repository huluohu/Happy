package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"reflect"
	"strings"
	"time"
)

// MediaCheckResult is a point-in-time observation, not an activation, a
// physical disk identity or a content backup. Never return private paths.
type MediaCheckResult struct {
	Operation           string `json:"operation"`
	Status              string `json:"status"`
	Code                string `json:"code,omitempty"`
	Receipt             string `json:"receipt,omitempty"`
	RegistrationMatched bool   `json:"registrationMatched,omitempty"`
}
type pinnedMediaReader interface {
	inspectPinnedMedia(context.Context, Release, Owner, string) (string, error)
}
type stoppedRegistration struct {
	directory ObjectIdentity
	id        ObjectIdentity
	pin       string
}

func readStoppedRegistration(c *ownedCustody, lease io.Closer) (stoppedRegistration, error) {
	if err := checkRegistrationLease(c, lease); err != nil {
		return stoppedRegistration{}, err
	}
	directory, err := c.fs.Stat(c.paths.Data)
	if err != nil || directory.Kind != "directory" {
		return stoppedRegistration{}, errUpgradeUserMediaUnavailable
	}
	names, err := c.fs.Names(c.paths.Data)
	if err != nil {
		return stoppedRegistration{}, errUpgradeUserMediaUnavailable
	}
	for _, name := range names {
		// The product may leave a stage from interrupted enrollment.
		// Even an exact copy of the final registration is not admissible.
		if strings.HasPrefix(name, ".folders-enrollment-") {
			return stoppedRegistration{}, errUpgradeUserMediaUnavailable
		}
	}
	confirm := func(id ObjectIdentity, pin string) (stoppedRegistration, error) {
		after, err := c.fs.Stat(c.paths.Data)
		if err != nil || after != directory {
			return stoppedRegistration{}, errUpgradeUserMediaUnavailable
		}
		return stoppedRegistration{directory, id, pin}, checkRegistrationLease(c, lease)
	}
	name := path.Join(c.paths.Data, upgradeFolderRegistration)
	before, err := c.fs.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		if _, again := c.fs.Stat(name); errors.Is(again, os.ErrNotExist) {
			return confirm(ObjectIdentity{}, "")
		}
		return stoppedRegistration{}, errUpgradeUserMediaUnavailable
	}
	if err != nil {
		return stoppedRegistration{}, errUpgradeUserMediaUnavailable
	}
	raw, err := readPinnedRegistration(c, name, before)
	if err != nil {
		return stoppedRegistration{}, err
	}
	defer clear(raw)
	pin := ""
	if !upgradeAppOnlyFolder(raw) {
		pin = digest(raw)
	}
	return confirm(before, pin)
}

// CheckEnrolledMedia never calls the manager to change state. The selected
// product runs its existing cold-folder reader as the service account under
// the original stopped lease. Ordinary management startup is independent.
func CheckEnrolledMedia(ctx context.Context, h ControllerHost) (MediaCheckResult, error) {
	return checkEnrolledMedia(ctx, h, "")
}

// CheckEnrolledMediaForRegistration additionally binds this stopped observation
// to the original enrollment receipt. It never authorizes a restore or start.
func CheckEnrolledMediaForRegistration(ctx context.Context, h ControllerHost, expected string) (MediaCheckResult, error) {
	if !hashPattern.MatchString(expected) {
		return MediaCheckResult{Operation: "check-enrolled-media", Status: "refused", Code: "invalid_registration_sha256"}, ErrUnavailable
	}
	return checkEnrolledMedia(ctx, h, expected)
}

func checkEnrolledMedia(ctx context.Context, h ControllerHost, expected string) (out MediaCheckResult, err error) {
	out = MediaCheckResult{Operation: "check-enrolled-media", Status: "refused", Code: "stopped_install_required"}
	defer func() {
		if err != nil {
			out.RegistrationMatched = false
			out.Receipt = ""
			out.Status = "refused"
			if errors.Is(err, ErrOutcomeUnknown) {
				out.Status = "unknown"
				out.Code = "observation_uncertain"
			}
		}
	}()
	reader, ok := h.(pinnedMediaReader)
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
	if !reflect.DeepEqual(start, locked) {
		return out, ErrUnavailable
	}
	out.Code = "registration_unavailable"
	first, e := readStoppedRegistration(c, lease)
	if e != nil {
		return out, e
	}
	if first.pin == "" {
		out.Code = "app_only"
		if first.id.Inode == 0 {
			out.Code = "not_enrolled"
		}
		return out, ErrUnavailable
	}
	if expected != "" && first.pin != expected {
		out.Code = "registration_mismatch"
		return out, ErrUnavailable
	}
	var previous string
	for i := 0; i < 2; i++ {
		out.Code = "media_check_unavailable"
		observed, e := reader.inspectPinnedMedia(ctx, release, receipt.Owner, first.pin)
		if e != nil {
			if errors.Is(e, errUpgradeUserMediaUnverified) {
				out.Code = "media_unverified"
			}
			return out, e
		}
		if !hashPattern.MatchString(observed) {
			return out, ErrUnavailable
		}
		out.Code = "observation_changed"
		if i != 0 && observed != previous {
			return out, ErrUnavailable
		}
		previous = observed
		if e = noPending(c); e != nil {
			return out, e
		}
		current, a, _, e := established(c, receipt.Owner)
		if e != nil || receipt != current || gate != a {
			return out, errors.Join(e, ErrUnavailable)
		}
		after, e := h.Observe(ctx)
		if e != nil || !reflect.DeepEqual(start, after) {
			return out, errors.Join(e, ErrUnavailable)
		}
		latest, e := readStoppedRegistration(c, lease)
		if e != nil || latest != first || ctx.Err() != nil {
			return out, errors.Join(e, ctx.Err(), ErrUnavailable)
		}
	}
	out.Status = "verified"
	out.Code = ""
	out.RegistrationMatched = expected != ""
	out.Receipt = previous
	return out, nil
}
