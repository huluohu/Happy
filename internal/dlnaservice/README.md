# Read-only UPnP AV / DLNA protocol slice

This is a real isolated HTTP + UDP implementation, **not a completed or certified
M21 DLNA module**. Gateway approval, owned-file storage, confirmed HTTP management
and a standalone Vue management component are implemented in this branch. App
mounting and full product qualification belong to central integration. Nothing here
scans a home directory or opens a native media path. See [management contract](../../docs/dlna-management.md).

## Integration contract

```go
type Resource struct {
    ID, Version, Title, MIME string
    Size int64
    ETag string // lowercase SHA-256 of exact media bytes
    Modified time.Time
}
type Snapshot struct { ApprovalID string; Resources []Resource }
type ReadSeekCloser interface { io.Reader; io.Seeker; io.Closer }
type ResourceProvider interface {
    Snapshot(context.Context) (Snapshot, error)
    Open(ctx context.Context, id, version string) (ReadSeekCloser, error)
}
func Digest(Snapshot) (string, error)
func Start(context.Context, Config, ResourceProvider) (*Service, error)
func (*Service) Address() string // actual http://IP:port
func (*Service) SSDPAddress() string // empty when SSDP is not enabled
func (*Service) Close(context.Context) error
```

`ApprovedShareID` and `ApprovedDigest` must come from an owner's exact explicit
**read-only public media sharing** approval. Compute the digest before approval;
never compute and auto-approve it merely because an administrator is logged in.
The digest binds all resource metadata including immutable content SHA/version,
not the listen/network/budget policy. The caller must independently bind those
Config values into its approved plan, and revoke this Service on that plan's
revocation/expiry. No management cookie/token is interpreted as a DLNA client
credential. There is no DLNA endpoint user-login system here: approved clients can
read approved media. Do not put secrets or unrelated private blobs in a provider.

`ResourceProvider` is a trusted capability boundary. `Open` must revalidate the
exact ID+version, honor context cancellation, return an independent seek cursor,
and never return bytes that changed after approval. `Close` must interrupt reader
I/O and be safe concurrently with Read/Seek. Reusing a mutable filename as a
versioned provider is **not** valid. The service checks size on each open, but
cannot make an arbitrary external provider honest about its SHA. Start validates
and copies metadata only, not entire payloads. Content changes require a new
approved service instance; no unapproved automatic reindex or refresh exists.

The built-in disk provider avoids that immutability gap:

```go
provider, err := Import(ctx,
    DiskOptions{Directory: approvedStagingDir, MaxBytes: approvedBytes, MaxItems: approvedItems},
    approvedShareID,
    []ImportResource{{ID: stableID, Title: title, MIME: mime, Reader: approvedReader}})
// Import streams and hashes already-authorized reader capabilities, consumes and
// closes them, and retains private anonymous file handles. It does not scan paths.
snapshot, err := provider.Snapshot(ctx)
fingerprint, err := Digest(snapshot) // obtain exact owner approval of this value
service, err := Start(ctx, Config{
    DeviceID: stableUUID, FriendlyName: name, HTTPListen: "127.0.0.1:0",
    ApprovedShareID: approvedShareID, ApprovedDigest: fingerprint,
}, provider)
// On revoke/stop, wait for service.Close; caller retains ownership of provider.
// On final disposal, provider.Close revokes its readers and releases disk storage.
```

Anonymous-file import currently requires removal of an open file. Linux was
runtime-tested. Unsupported platforms fail closed, with no named mutable-file
fallback. Staging directory is an authorized write destination, not a read root.
Existing managed resource adapters may implement ResourceProvider directly, but
must preserve the stronger immutable version/identity contract above.

## Actual supported protocol surface

- Device description: MediaServer:1, ContentDirectory:1, ConnectionManager:1;
  matching SCPDs with actual actions, arguments, types and evented state.
- ContentDirectory: GetSearchCapabilities, GetSortCapabilities, GetSystemUpdateID,
  Browse and Search. Real DIDL-Lite root and media items, stable caller IDs,
  deterministic default ordering, metadata/direct children, pagination including
  zero requested count, mandatory fields and requested resource metadata.
  An approved opt-in layout adds synthetic Audio, Video, and Photos containers
  only for nonempty categories. Search on a container stays within its category;
  root search spans the whole approved manifest. File IDs, stream endpoints, byte
  fingerprint and access scope are unchanged; the catalog update ID changes.
- Search and sort capabilities are `dc:title,upnp:class,res@size`. Happy's
  supported subset keeps title and class comparisons case-insensitive and
  lexical even for numeric-looking text. They support relational comparisons,
  contains, doesNotContain, derivedfrom and exists.
- `res@size` uses the approved snapshot's byte count. Use `exists true` or
  `exists false`, or `= != < <= > >=` with a quoted decimal integer (ASCII
  digits with one optional leading `+` or `-`). Size does not fall back to
  string matching: other operands and string operators return 708. Missing
  container sizes sort last and match only `res@size exists false`, not zero
  or inequality. Parentheses and AND-before-OR precedence apply. Unsupported
  sort returns 709; missing object/container 701/710.
- ConnectionManager: GetProtocolInfo reflects actual offered MIME types;
  GetCurrentConnectionIDs returns standard implicit connection 0;
  GetCurrentConnectionInfo returns accurate limited out-of-band information,
  Unknown status, -1 Rcs/AVTransport/peer IDs; nonexistent connections get 706.
- Optional mutating CDS/CM actions are not advertised and return 401, not empty
  success. No transcoding, transport control, metadata probing or codec claims.
- HTTP GET/HEAD, standard single/suffix/multipart byte ranges, 416, ETag conditional
  requests, exact size/type, cancellation and reader reclamation. DLNA byte-seek
  capability OP=01, CI=0; no DLNA profile names or certification flags invented.
- Opt-in SSDP UDP: five correct UUID/root/device/service identities, M-SEARCH
  targets/all, randomized response within MX, cache lifetime, repeating alive and
  final byebye. Default transport is disabled; real owned loopback unicast is
  tested. Exact approved LAN/interface and multicast mechanisms exist, but actual
  LAN group membership/sending has **not** been executed or qualified.
- Opt-in GENA: Config.EventTargets must approve exact numeric callback IP:ports
  within the approved loopback or exact private-interface subnet/client ACL. Actual initial NOTIFY state, SID, sequence 0, lease renew/expiry,
  unsubscribe and source-IP binding. Snapshot is immutable, so no later changing
  state exists. No DNS, redirects, proxy environment or arbitrary callback hosts.
  With no callback targets, subscription endpoints explicitly return 501.

## Bounds and defaults

- No UDP socket or unsolicited packets unless `SSDP` is non-nil.
- Default HTTP `127.0.0.1:0`, source ACL `127.0.0.1/32`. Non-loopback requires
  `NetworkScope` with exact interface name/index/primary address+prefix, RFC1918
  subnet, exact listen/advertise and source CIDRs. `ApprovedNetworkDigest` binds
  all resources, device, limits, targets and interface policy. No DNS/wildcard,
  public/broadcast source, wider subnet, arbitrary advertise or callback target.
- Opt-in multicast requires exact `239.255.255.250:1900`, explicit interface,
  approved notify target and SSDP port1900; TTL 1..2. Code joins only that group,
  validates receive interface/destination and pins send interface/source via
  packet info. Interface identity is revalidated before traffic and periodically.
  No real LAN packets or group joins were used for development tests. Linux
  named-interface reads use read-only ioctls; alternate IPv4 aliases are not
  supported. No network settings are changed.
- Default catalog: 1 TiB declared bytes / 1024 items; hard maxima 1 PiB / 4096.
  These are stream/storage budgets, not RAM allocation. Import has its own explicit
  same-sized byte/item budgets. No entire media file is loaded into RAM.
- 16 active requests by default, maximum 64; accepted HTTP connections are bounded
  to twice that number. Busy requests get 503. 16 KiB HTTP header budget;
  SOAP default 64 KiB, hard maximum 256 KiB. Invalid XML, DTD, duplicate args,
  extra XML roots, duplicate action/type headers and non-XML control bodies fail.
- Media total deadline default 2 hours, maximum 24 hours; configurable idle default
  15 seconds, maximum 1 minute. Slow network writes have a refreshed idle deadline.
  Control/description handlers have at most 10 seconds; HTTP read/header and idle
  connection limits are separate. Stop cancels sources, closes sockets and joins
  handlers/workers. A timed-out Close keeps cleaning and can be awaited again.
- SSDP input maximum 2048 bytes, MX 1..5, 20 incoming queries/second global, 16
  pending response tasks, at most 8 notification targets; max-age 30 minutes by
  default. GENA 16 subscriptions, four concurrent notifications, 5-second network
  budget, at most 16 approved callbacks, lease capped at 1800 seconds.

## Verification and explicit gaps

Package tests use owned temporary files, real loopback HTTP and UDP clients, a
valid locally generated PCM WAV, a 32 MiB transport stress payload with high-offset
Range, and actual GENA callback HTTP servers. Stress payload bytes marked MP4 in
transport tests are deliberately not codec/playback evidence. Tested cancellation,
idle expiry, concurrency budget, duplicate/malformed input, stream close, stop,
HTTP/UDP socket rebinding and immutable import after source replacement.

**Implemented but not runtime-qualified:** actual LAN listening, multicast group
joining/sending, real interface changes and non-Linux network paths.

**Not implemented/qualified:** IPv6 SSDP, real TV/phone/control-point playback or
interoperability, broad OS/hardware qualification, DLNA certification/profile/media
format validation, HTTPS UPnP/SSDP transport. TLS is intentionally not silently
replaced by HTTP. Broader container/folder metadata, playlists, thumbnails, dynamic
library changes and optional write actions are not implemented. No external media,
network, dependency install, upload or real account/device was used.

Consequently, only this package's scoped protocol and safety behavior is verified.
Do not change the M21 acceptance matrix to complete based on these tests alone.
Full project regression, App mounting, browser visual/accessibility testing and
central configuration/UI acceptance remain the integration owner's responsibility;
its long suite is deliberately not duplicated.

## Primary references

- UPnP Device Architecture 1.1 (using its UPnP/1.0 compatibility wire surface):
  https://openconnectivity.org/upnp-specs/UPnP-arch-DeviceArchitecture-v1.1.pdf
- ContentDirectory:1 v1.01, Browse/Search, DIDL-Lite and errors:
  https://upnp.org/specs/av/UPnP-av-ContentDirectory-v1-Service.pdf
- ConnectionManager:1 v1.01, implicit connection and supported action semantics:
  https://upnp.org/specs/av/UPnP-av-ConnectionManager-v1-Service.pdf
