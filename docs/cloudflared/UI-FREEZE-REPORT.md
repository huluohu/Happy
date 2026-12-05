# M22 detached UI verification

Base ade7e397fd619ea8e051fe094ad19c8f0bb11135. This lane changes no shared App, global API, schema, backend authority or native component configuration. Backend contract is f18df5d plus b2946e0 capability projection. Fixed metadata still says `liveQualified:false`; runtime `not_connected` means only a process exists.

Implemented: approved public-State HTTP source selector and read-only origin/Host; save-only prepare; distinct start/stop approval with original RunID; global configuration version separately labeled from M22 sequence; actual-dispatch key-free evidence; execute response only pins; dedicated fresh namespace receipt settles one exact original record; merge-only multiunknown collection; same-owner newer session/book read-only recovery; full authority privacy invalidation independently of temporary reading; late-response/401 guards; six locales and canonical native/shared controls. No arbitrary URL, provider credential, native path, binary path or executable recovery key enters this UI.

## Evidence

Evidence directory: `cloudflared-ui-evidence` beside the isolated clone. Logs preserve failed attempts rather than relabeling them.

- Golden: `web/tests/fixtures/cloudflared-go-wire.json` is the actual Go `TestCloudflaredPublicWireGolden` output from the b2946e0 backend, copied from `cloudflared-adapter-evidence/public-wire-golden.json`. Parsed JSON content is identical; the repository fixture has one formatter-added final newline (6802 versus6801 bytes), so this is not a byte-identical artifact claim. Its start/stop global version1 and module sequence2 are distinct. Generation used owned launcher fixtures, not provider Start.
- `45-freeze-focused.log`: 25 model/API/compiled-mounted tests pass, no skip, 3.559s. Actual wire traverses the canonical bounded transport in API tests; compiled component tests use explicit synthetic adapters/status variants. These are not browser/provider tests.
- Real RED→GREEN: missing source/model API; queued source readiness change (`27-source-queue-red.log`); exact Go zero instant (`28-zero-time-red.log`); distinct module label (`31-version-label-red.log`); success-without-hook cannot fabricate root evidence (`35-nohook-red.log`). All original assertions are retained in final focused tests.
- `43-component-type.log`: existing-cache vue-tsc noEmit passes. `42-component-lint.log`: affected source/tests eslint passes. `41-component-format-check.log`: affected Prettier passes. Initial missing-xterm cache typeblock remains in `07-foundation-type.log`; complete existing official cache resolved it in `07b`. Wrong-relative-path lint attempts remain in `36`/`40`; real checks are `42`/`43`.
- `39-component-build.log`: actual detached production library build, unchanged canonical CSS + component + model + API, 38 modules, 2.09s. Reproducer is `build-component.mjs` in evidence. No global App build claim.
- `44-m22-scoped-premium.json/log`: official cached Premium strict audit of exact affected sources plus unchanged canonical style/contracts: 0 findings. Not whole-site qualification.
- Initial mounted failures exposed cross-realm reactive-array publication (`21`–`25`). Final Evidence events are detached plain full arrays; mounted `structuredClone` and zero-unhandled-error assertions remain active.

## Separate existing textarea repair

Commit ab91aedf47184be8931d69889f88fafb4d84f4be is deliberately separate: FTP and Rclone textareas explicitly use the canonical resize-none class; Rclone no longer overrides it with resize:vertical. Real scoped official strict two-errors→zero is `19`→`20`, and affected mounted/static31 passed in `13`. The whole-clone repaired strict attempt `14` timed out180s; it is not a whole-site pass. Central owner will run full integrated gates.

## Reproduction

From this clone, with its existing cached web/node_modules:

```sh
node --experimental-strip-types --test web/tests/cloudflared-model.test.ts web/tests/cloudflared-api.test.ts web/tests/cloudflared-mounted.test.ts
cd web
node node_modules/vue-tsc/bin/vue-tsc.js --noEmit
node node_modules/eslint/bin/eslint.js src/CloudflaredManagement.vue src/cloudflared-model.ts src/cloudflared-api.ts src/cloudflared-locales.ts tests/cloudflared-model.test.ts tests/cloudflared-api.test.ts tests/cloudflared-mounted.test.ts --max-warnings=0
```

Integration requirements are in `UI-CONTRACT.md`, including root recognition of original Evidence at dispatch and full strict fresh Job comparison before a one-record clear. Detached coverage does not qualify the not-yet-installed App wrapper. No external provider Start/connectivity, real browser/IME/AX/hardware, Docker, non-Linux or production remote exposure qualification is claimed. Credentials/CA/native startup remain operator-controlled backend responsibilities.


## Independent focus correction after 7390e8d

Reviewer test-only commit55fa97fb699351bff2bb10ab2904ad14fe9db8c1 was imported unchanged as1b01907. Both original assertions reproduced RED in `46-focus-review-red.log`: delayed preview/cancel responses overwrote an intervening user move to the hostname control. Only `CloudflaredManagement.vue` is changed in the correction: each request captures the current document focusin generation; delayed automatic focus verifies that original lease, the current authority/request epoch, and a separate latest-focus-task ticket. Mounted listener removal and request invalidation prevent retired work from acting. Normal invalid-field focus and normal cancellation return-focus remain covered by the original tests; automatic focus was not globally disabled. No App/shared control changes.

`48-focus-fixed-focused.log` records all original25 plus both unchanged independent probes GREEN27/27, no skips, 4.419s. `49-focus-type.log` and `50-focus-lint.log` are empty passing logs; `51-focus-format-check.log` passes. `52-focus-component-build.log` and `53-focus-scoped-premium.json/log` repeat the same detached-build and affected-source-only qualification, not integrated App/browser/provider or whole-site qualification.
