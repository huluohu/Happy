# Narrow reading/established-stream split

Baseline eb4c692 recovery contract is unchanged. Evidence100 real compiled
component + actual TerminalConnection, owned synthetic renderer/socket: three
RED cases showed reading killed an existing stream, no proactive failed-authority
close and fresh controls not disabled. First-frame refusal already passed and
was retained. Evidence101 all four GREEN;105 expanded25 terminal tests pass,
including delayed read→reading→ready releasing busy, actual input/output during
retained reading, no second ticket/reconnect and synchronous failed/permission/
owner/session/book/config/route closure before updated child props arrive.

The previous root-live-refusal test now captures the original form handler
before authority invalidation, then invokes that stale handler after the form
is removed; its zero-preview/zero-recovery assertions remain unchanged. Shared
synthetic harness gains only optional globals for owned location/CSS inputs.
No actual xterm/browser/IME/AX/ConPTY/Docker qualification is inferred.

Only the optional connectionContext split and associated fresh/read lifetime
are changed. No new terminal capabilities or public App/API edits. Existing
unknown evidence/strict fresh receipt semantics and fixed-profile/not-sandbox
limits remain. Root callback must obey public-wire-contract.md.

Final scoped gates:105 targeted25/25;106 format0;107 type0;108 lint0;
109 actual component+xterm production bundle20modules1.61s;110 changed-source
premium strict0errors. Entire site gate deliberately not rerun.

## Independent regression follow-up

The independent `5a457f` probe reproduced a private-inventory regression: while
freshness was already absent during reading, changing authority with no socket
left the prior owner's session IDs rendered. The collapsed freshness key and
connection-only runtime key could not observe this transition.

A separate synchronous watcher now observes active/blocked, the complete props
context, and the retained authority callback tuple even without a connection.
Any change aborts the outstanding request, advances its epoch, clears private
status/review/selection, and disconnects. Same-authority pure reading leaves this
key unchanged, so established connections remain live. Recovery evidence is not
removed or rebased by this invalidation.

Evidence in `terminal-evidence`: `111-private-authority-red.log` reproduces the
original independent assertion; `112-private-authority-green.log` has 28/28
focused tests, including both unmodified-assertion independent probes and new
no-connection reading boundaries for owner/session/book/config/route/failed/
permission before child prop delivery. Type, scoped lint, formatting and actual
standalone component build logs are `113`–`116`. This is not whole-App, browser,
Docker, cross-platform, or independent approval of this new correction.
