# Maintained upstream with narrow Happy source patch

Official source: https://github.com/fclairamb/ftpserverlib/tree/v0.33.2
Tag v0.33.2, 2026-11-15, Git origin a969ec147fe0647efaa4145dba448c437d482286.
Retrieved via official proxy.golang.org and verified by sum.golang.org using Go1.27.4:

- module h1:v5KIqlzk+n5TpYb39w93vtyYpWZmjlpXINtlL7/8m6g=
- go.mod h1:kvHAaE6wFlfEzI4RwCViiNJrZb2Dne8wpOMng4ySvV8=
- license.txt is the unchanged upstream MIT license, read before adoption.

Only upstream production Go files, original README, license, go.mod and go.sum
are included. No upstream tests/examples/CI/agent instructions are copied or run.
UPSTREAM.sha256 lists original official bytes for every included upstream file.
UPSTREAM.patch is the complete difference in included source: three files only.
No upstream protocol body is replaced with a newly invented implementation.

Changes:
1. Both nonmultiplex passive bind paths inherit the exact accepted control local
   IP from creation. There is no transient wildcard bind before a wrapper.
2. Optional client-aware passive listener wrapper, invoked before TLS wrapping,
   lets the owner associate a listener with its exact control session for session-
   unique TLS ticket keys, live revocation and lifecycle ownership. Existing
   upstream wrapper remains a fallback. This is a local API, not an upstream claim.
3. Clear a Happy driver's optional one-upload declaration on ABOR, a new ALLO,
   and directory navigation, including commands rejected before the driver sees them.
   Drivers without the capability and upstream protocol responses are unchanged.

The owner disables passive multiplexing and all active mode. The multiplex path
is deliberately unused, not asserted exact-bind patched. The retained upstream
Stop only closes listeners; Happy's own service wrapper additionally owns and
closes control/data sessions, joins transaction handles and exposes Done.

Reconstruct by obtaining the official version above, checking UPSTREAM.sha256 for
included paths, then running `patch --fuzz=0 -p1 < UPSTREAM.patch` from the
verified source directory. Its insertion-only hunk has no context; if using Git,
pass `--unidiff-zero` with `git apply`. No external source or binary was
executed during provenance verification. Compilation/test of recognized registry
source occurred only after explicit authorization and source review.

External package requirements used by production: afero1.15.0, x/sys0.50.0 and
existing x/text. Upstream test-only dependencies are not imported by Happy.
Official library maintenance and checksum matching are not a security certification.
