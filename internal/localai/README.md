# Fixed native local AI runner (candidate)

This package is a native-only process boundary, not an HTTP endpoint, authorization grant, model installer, or complete Happy AI feature. Formal owner consent, actor-scoped evidence selection, request revocation and UI integration remain the caller's responsibility. Do not pass user-selected host paths or arguments from a webpage to `Open`.

## Installation

Only Linux/amd64 is supported. Operator-provided absolute engine/model paths must refer to regular single-link files, owned by root/current UID, without group/other write or setid permissions. The compiled digest allowlist is **not configurable**. The engine is a locally verified build of official llama.cpp commit `b1b770d90d94cad9e9ea5b993bdbc383a522fb28`, not an upstream signed binary. The model is the official Qwen GGUF revision `df5bf01389a39c743ab467d734bf501681e041c5`, qwen2.5-0.5b-instruct-q4_k_m.gguf (491400032B, Apache-2.0). Preserve upstream MIT/Apache notices during installation.

Opening hashes original files, copies into Linux sealed anonymous memory snapshots and verifies metadata/digests; snapshots prevent executable/model same-inode mutation after hashing. Original identities and hashes are rechecked around each request. Sealed model memory costs approximately469MiB in addition to inference allocations. No unsupported memfd fallback. Source files are never chmodded, overwritten or removed.

The engine dynamically depends on the system loader, libc, libm, libstdc++ and libgcc. Successful native execution does **not** establish support in Happy's Docker runtime. Deployment must separately verify trusted runtime libraries, memory and normal memfd execution support.

## Request and result semantics

`Ask` accepts nonempty valid UTF-8 up to4000bytes, rejecting NUL and engine control delimiters. The prompt is carried in an inherited anonymous pipe, never plaintext argv, environment, a temporary file or package log. Fixed trusted framing is applied. Engine and model are inherited sealed descriptors. Environment and argv are fixed; no server, tool or cloud fallback is enabled.

One request at a time, no queue; context1024, maximum128 generated tokens by default (64 with the explicit brief startup profile), two threads,90second request deadline,16KiB stdout and16KiB stderr limits. Bytes and tokens are different units. Oversized initial token context is rejected by the fixed engine; accepted generation may stop due to a budget. `Result.Finish` is always `unspecified`, never a claim of natural EOS, complete answer, correctness or exact token usage. The engine's textual `[end of text]` marker is retained as untrusted text and not parsed as trusted completion status. Model text has no command/tool authority.

Detectable byte overflow, invalid UTF-8, nonzero exit, timeout or cancellation returns no success text. Raw stderr and process errors never reach public errors. Closing denies new requests immediately, cancels active work and returns success only after process/pipes and active requests join. A cancelled Close context is not proof closure finished; repeat Close to join. Process group cleanup occurs before reaping its leader to avoid PID reuse races.

`--offline`, fixed local descriptors, clean environment and disabled network-related build options constrain the selected invocation; they are **not an OS network sandbox**. Do not claim enforced network isolation.

## Verification

Use focused race tests with the project toolchain. `TestRealFixedEngine` requires explicit `HAPPY_TEST_LOCALAI_ENGINE` and `HAPPY_TEST_LOCALAI_MODEL` paths to the verified owned assets. If missing it skips and provides no real-model qualification. Test-only helper processes prove custody, private transport, cancellation and output handling, not model intelligence. Real assets, models, binaries and prompts from users must never enter recovery ZIPs. Product integration and independent acceptance are still required.
