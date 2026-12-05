# Typed Coraza boundary, not complete M19

Pinned official Coraza v3.8.1 (security release), verified via normal Go proxy and
sumdb. The product package evaluates real Coraza phases 1-4, RE2/libinjection
operators, detect/enforce and exact method/path/specific-rule exceptions.

Only typed rules are compiled. Rule variables, operators, phases and fixed deny
status/actions are allowlisted. ASCII patterns are <=512 bytes and may not contain
quotes, backslashes, control bytes or dynamic macros. Use character classes rather
than backslash escapes. No uploaded SecLang, includes, file/remote operators,
process actions, callbacks, arbitrary ctl or new plugins are accepted. Exceptions
compile bounded immutable variants (<=8); no untrusted runtime ctl is constructed.
RootFS denies all file opens; audit/debug/error output is disabled. Results contain
only digest/mode/rule ID/phase and excepted IDs, never Coraza match values.

Requests/responses are <=1MiB each, <=32KiB headers, <=64 rules, <=16 concurrent
transactions, <=5s transaction budget. Defaults are supplied by the caller and
never silently filled on wire input. JSON has <=64 nesting and <=512 total tokens;
query/form arguments <=512. Multipart, compressed bodies, gRPC and upgrades are
unsupported and fail closed even in detect mode. Memory buffer limit equals the
hard prechecked body limit. Typed policy IDs and content contribute to immutable
SHA256 along with the pinned engine version. Caller mutation cannot alter it.

Normal Coraza builds create/delete a fixed temporary-directory writeability probe
at compile time. RootFS does not eliminate that probe. The official no_fs_access
build tag is needed for a host-wide zero-filesystem requirement; this package does
not silently impose it or claim OS/process isolation. Multipart is rejected before
its parser could write uploaded files. Engine CPU operations are synchronous and
not hard-preemptible by context; checks prevent late phase results, not a hard CPU
sandbox. Close cancels and joins transaction ownership; callers must always close
the returned transaction (the planned HTTP adapter owns that responsibility).

This is not complete CRS/SecLang compatibility, full WAF/account management,
unbounded/streaming response protection, WebSocket/gRPC coverage or browser
acceptance. Existing Gateway authority and persistence must own activation and
rollback. Engine compilation alone does not grant management or serving authority.
