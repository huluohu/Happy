package ddnstencent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	describeDeadline = 4 * time.Second
	tc3Algorithm     = "TC3-HMAC-SHA256"
	tc3Service       = "dnspod"
	tc3Suffix        = "tc3_request"
	tc3Headers       = "content-type;host;x-tc-action"
)

var tc3ID = regexp.MustCompile(`^[A-Za-z0-9]{4,128}$`)

// No credential source or storage exists at this stage. The package's
// private observation path is exercised only with an injected fixture.
type tc3Credentials struct {
	secretID  string
	secretKey []byte
}

func hexSHA256(input []byte) string {
	digest := sha256.Sum256(input)
	return hex.EncodeToString(digest[:])
}

func tc3MAC(key []byte, input string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, input)
	return mac.Sum(nil)
}

func tc3Authorization(spec DescribeRequest, at time.Time, credentials tc3Credentials) (string, string) {
	if !tc3ID.MatchString(credentials.secretID) ||
		len(credentials.secretKey) == 0 || len(credentials.secretKey) > 256 ||
		at.Unix() <= 0 || at.UTC().Year() > 9999 {
		return "", ""
	}
	date := at.UTC().Format("2006-01-02")
	timestamp := strconv.FormatInt(at.Unix(), 10)
	scope := date + "/" + tc3Service + "/" + tc3Suffix
	signed := "content-type:" + spec.ContentType + "\n" +
		"host:" + spec.Host + "\n" +
		"x-tc-action:" + strings.ToLower(spec.Action) + "\n"
	canonical := spec.Method + "\n" + spec.Path + "\n\n" +
		signed + "\n" + tc3Headers + "\n" + hexSHA256(spec.Body)
	stringToSign := tc3Algorithm + "\n" + timestamp + "\n" + scope + "\n" +
		hexSHA256([]byte(canonical))
	seed := append([]byte("TC3"), credentials.secretKey...)
	defer clear(seed)
	dateKey := tc3MAC(seed, date)
	defer clear(dateKey)
	serviceKey := tc3MAC(dateKey, tc3Service)
	defer clear(serviceKey)
	signing := tc3MAC(serviceKey, tc3Suffix)
	defer clear(signing)
	signature := tc3MAC(signing, stringToSign)
	defer clear(signature)
	return tc3Algorithm + " Credential=" + credentials.secretID + "/" + scope +
		", SignedHeaders=" + tc3Headers + ", Signature=" + hex.EncodeToString(signature), timestamp
}

func validDescribeHeaders(header http.Header) bool {
	contentTypes := header.Values("Content-Type")
	if len(contentTypes) != 1 || len(header.Values("Content-Encoding")) != 0 {
		return false
	}
	kind, params, err := mime.ParseMediaType(contentTypes[0])
	return err == nil && kind == "application/json" &&
		(len(params) == 0 || (len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")))
}

// readDescribeRecord never supplies a default transport. The injected
// transport must honor the request context through response-body reading.
// This layer issues one RoundTrip and handles no redirects or retries.
func readDescribeRecord(parent context.Context, s Selection, at time.Time, credentials tc3Credentials, transport http.RoundTripper) (Observation, error) {
	if parent == nil || parent.Err() != nil || transport == nil {
		return Observation{}, errObservation
	}
	spec, err := BuildDescribeRecord(s)
	if err != nil {
		return Observation{}, err
	}
	authorization, timestamp := tc3Authorization(spec, at, credentials)
	if authorization == "" {
		return Observation{}, errObservation
	}
	ctx, cancel := context.WithTimeout(parent, describeDeadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, spec.Method, spec.Scheme+"://"+spec.Host+spec.Path, bytes.NewReader(spec.Body))
	if err != nil || ctx.Err() != nil {
		return Observation{}, errObservation
	}
	req.Host = spec.Host
	req.GetBody = nil
	req.Header.Set("Content-Type", spec.ContentType)
	req.Header.Set("X-TC-Action", spec.Action)
	req.Header.Set("X-TC-Version", spec.Version)
	req.Header.Set("X-TC-Timestamp", timestamp)
	req.Header.Set("Authorization", authorization)
	response, err := transport.RoundTrip(req)
	if response != nil && response.Body != nil {
		defer response.Body.Close()
	}
	if err != nil || ctx.Err() != nil || response == nil || response.Body == nil ||
		response.StatusCode != http.StatusOK || response.ContentLength > describeResponseLimit ||
		!validDescribeHeaders(response.Header) {
		return Observation{}, errObservation
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, describeResponseLimit+1))
	if err != nil || ctx.Err() != nil || len(raw) > describeResponseLimit {
		return Observation{}, errObservation
	}
	observed, err := DecodeDescribeRecord(s, raw)
	if err != nil || ctx.Err() != nil {
		return Observation{}, errObservation
	}
	return observed, nil
}

// BindDescribeRecord isolates one selection and credential snapshot for an
// explicitly injected transport. The caller must finish all uses before
// releasing the snapshot. There is no default transport or startup call site.
func BindDescribeRecord(s Selection, secretID string, secretKey []byte, transport http.RoundTripper) (read func(context.Context, time.Time) (Observation, error), release func(), err error) {
	if !validSelection(s) || !tc3ID.MatchString(secretID) || len(secretKey) == 0 || len(secretKey) > 256 || transport == nil {
		return nil, nil, errSelection
	}
	key := bytes.Clone(secretKey)
	credentials := tc3Credentials{secretID: secretID, secretKey: key}
	return func(ctx context.Context, at time.Time) (Observation, error) {
			return readDescribeRecord(ctx, s, at, credentials, transport)
		}, func() {
			clear(key)
			credentials = tc3Credentials{}
		}, nil
}
