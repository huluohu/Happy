# Pure model slice 1

Design input d15574, no runtime/store authorization. The implementation is only internal/autoddnsmodel. No core imports, no I/O, no schema or grant issuance.

Implemented: fixed UTC nanosecond parser; closed request JSON; original actor/plan/seq receipt binding with opaque digest shape (not semantic operation/target digest recomputation); rearm/first-due grid and <=7d budget arithmetic; one-slot nonrenewing accounting with immutable-copy candidates, run/write counters, consumed due/clock monotonicity, at most128 unknown+reservation binding indices, at most2 reserved, unknown recovery, no unknown verification/release. A Fence is explicitly an abbreviated binding index, NOT full durable intent evidence.

Not implemented: signed/original authority provenance, control commit/highwater issuance, full phase/status/code codec, full immutable run/fence evidence, pre-send cancellation token, scheduler tick missed-window behavior, renewal/replacement/multi-slot global table, fixed-size slots, actual outer diskState capacity, persistence/restart, provider calls, automatic DDNS, public HTTP/UI. Exported values are untrusted models, not authority or a product state reader. Callers must not wire them into product as-is.

ReserveDue assumes separate grid/window selection. NextDue is first/rearm grid, not tick scheduling. Verified assumes trusted verified-result input and never releases unknown; there is no claim the model can prove a network result. Entire package is isolated pending independent review.
