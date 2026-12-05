# Public ticket expiry normalization

A real Gateway using a fixed+08:00 view of its clock issued expiry with+08:00.
Evidence87 logs only `{expires:...}` (never the ticket token) and reproduces the
strict UTC wire expectation failure. Evidence88 feeds that exact expiry to the
unchanged frontend Z-only decoder with a newly synthetic local token/sessionID:
RED terminal_response_invalid. No Job timestamp grammar was weakened.

IssueTerminalTicket now exposes `r.attachBy.UTC()`. The internal attach deadline,
comparison and30-second duration are unchanged. The Go test explicitly verifies
Equal against the original attachBy instant. Evidence89 Go race passes and93
feeds the new actual public expiry to the unchanged strict frontend decoder:
GREEN. Original issued ticket bytes are never printed or saved. Test clock
replacement is under g.mu, not a production clock or security bypass.
