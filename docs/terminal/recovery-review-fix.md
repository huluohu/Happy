# Independent UI recovery review corrections

Baseline74c6ba6; reviewer c1caae7. Evidence82 first reproduces the three original
probes. The actual-dispatch transport now has a fifth callback; the synthetic
fixture models a dispatched network failure by calling it before throwing.
The two probes that replace a parent transport now await Vue prop delivery
before clicking: without that flush, the child called the old adapter, not the
probe's replacement. Probe assertions remain unchanged. This is harness timing
correction, not a weaker recovery requirement. Evidence86 all17 passed including
three probes; final94 targeted20/20 adds complete recovery/key pin/merge and live
root authority checks. Original tests expecting root execution-key/null clearing
were updated to the safer reviewed contract, not retained as contradictory rules.

- Pre-dispatch reject produces no unknown/recovery publication. Dispatch callback
  validates live original context and synchronously records read-only evidence.
- Strict execute response may pin job identity, never settle. A distinct queued
  fresh original receipt must match tuple plus known jobId/actor/at. Error,
  running, unknown and malformed results keep uncertainty. Only settled(original,
  strictJob) clears one tuple; recovery events are full-array additions/updates.
- Root recovery has no key or executable Review, only exact immutable original
  evidence and nullable job pin metadata. Original same-owner book may be read
  under a later book without rebasing. Null/empty/missing records cannot clear.
- Required live currentContext callback gates read adoption, HTTP dispatch and
  WS input/output/ready even before child props are delivered. A disposed renderer
  retains only its old connection, not a replacement. No automatic retry/reconnect.

Final lane qualification: evidence94 tests20/20;95 type0;96 scopedlint0;
97 scopedformat0;98 actual standalone xterm component build20modules1.54s;
99 changed-source official premium strict0errors. No full-site rerun, App/API
modification, browser/ConPTY/Docker or arbitrary-shell/sandbox qualification.
The separate c009852 core change normalizes only public ticket expiry to UTC;
its proof and preserved original deadline are documented separately.
