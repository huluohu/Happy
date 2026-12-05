# Task6 controlled StageB verification

Date: 2026-11-09. This is local source, portable-test, build and package verification, not release approval or Linux lifecycle qualification.

## Exact source and review

Verified commit: `78e4dc6fb5410b71d256587fdd252b7635509926`.
Verified tree: `4a351716cb07889e543268e40d4dac864277b0fb`.
Independent review range: `9144ea06f4a2b9d06667999b7fae08822e2faeb8..78e4dc6fb5410b71d256587fdd252b7635509926`, approved for controlled StageB with zero Critical/Important findings. StageA final focused race was184/41 top-level; the earlier182 count was an intermediate checkpoint, not the final freeze.

Before, after every gate/build/package step, and after final scans: clean source, identical HEAD/tree and all1,264 tracked SHA256 values. This closing commit changes only documentation and safe evidence. It must not be substituted for the source identity embedded in real artifacts. No long-suite rerun or new product build was performed for the documentation-only closure. Original Happy, both author clones and accepted integration remain unchanged; source.json records exact identities and pre-existing untracked paths.

## Actual successful commands

- `sh scripts/check.sh`: exit0, one run,1790.296seconds. Visitor Node11/11, management Node251/251, format/ESLint/typecheck/build, product vet/race, package fixtures8/8, and one isolated native check all passed. Product core race1035.663seconds; server157.365seconds. Three packages correctly report no test files rather than invented tests.
- Adapter normal and race: each658 pass/192 top-level,0fail/0skip. Normal164.678seconds, race554.776seconds. Host/Linux amd64/Linux arm64 vet, deterministic test, two helpers and four test binaries passed; qualification tag was compile-only. No Linux artifact was executed.
- `sh scripts/build-matrix.sh`: exit0,34.344seconds;18 compile-only outputs across Linux/macOS/Windows amd64/arm64.
- `sh scripts/go.sh build -trimpath -o bin/happy-stageb-78e4dc6 ./cmd/happy`: exit0, independent host product build.
- `sh scripts/package.sh stageb-78e4dc6`: exit0,7.411seconds. Exactly four legacy archives plus two additional native archives.
- `python3 -B scripts/verify-packages.py stageb-78e4dc6`: exit0,1.376seconds. Exact six-entry checksums, original legacy paths/licenses/SBOM, native closed inventory/build evidence, same legacy/native Linux product bytes and deterministic strict archive reconstruction passed. These are real product artifacts, distinct from the eight synthetic regression fixtures.

Exact commands, exits, timings, log hashes, source hashes and artifact metadata are in the deterministic raw archive/manifest, results.json, source.json and artifacts.json. The full adapter JSON streams and internal check steps are retained, not just a success summary. Initial StageA failed RED/setup outputs remain in StageA and its earlier checkpoint; no failure history was deleted.

## Current scans and tool provenance

Official govulncheck1.9.0 and actionlint1.7.12 were compiled with existing Go1.27.3 using isolated caches from proxy.golang.org and sum.golang.org. Tool binaries were not committed; sources, installed versions, compiler metadata, hashes and functional checks are retained. Product dependency/lockfiles and toolchain pins did not change. Existing locked web dependencies were materialized once offline with ignore-scripts; no package version changed.

- actionlint1.7.12, `-shellcheck= -pyflakes=`: exit0 for current repository workflows. This does not claim a remote GitHub workflow run or optional external shell/python linters.
- Premium1.4.0, strict static auditor: exit0, zero findings. This is static contract evidence, not browser, assistive-technology or physical-device qualification.
- npm audit against registry.npmjs.org: exit0, zero vulnerabilities. The user explicitly authorized dependency-name/version transmission for this audit before execution.
- govulncheck against vuln.go.dev, including both adapter packages: exit0, zero reachable vulnerabilities and zero imported-package vulnerabilities. One module-only advisory remains: [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932), unmaintained/unsafe x/crypto/openpgp in required x/crypto v0.58.0. This package is not imported/called; the shared gate explicitly forbids its dependency. The verbose result is retained. Do not describe this as zero module advisories. The same explicit audit permission preceded execution.

The two network scans were initially not run while awaiting explicit destination/data authorization, then actually executed successfully on the frozen source. Earlier BLOCKED states are not counted as passes. A bounded verbose Go scan identified the module-only advisory; the long test gate was not repeated.

## Real package identity and interpretation

Version label: `stageb-78e4dc6`. Archive names/hashes are preserved from the exact six-entry SHA256SUMS. Native releaseId is `candidate-78e4dc6fb5410b71d256587fdd252b7635509926`, releaseSequence1. Both inventories have empty predecessors/compatibilityFiles and both manifests have empty upgradeFrom. Go1.27.3, CGO0, GOAMD64=v1 or GOARM64=v8.0, source commit/tree and actual ELF/Go metadata are explicit. verificationSHA256 binds the real compile-and-metadata record only; it does not prove tests, scans, provenance or Linux compatibility.

The native product file is the same matching just-produced Linux legacy product binary. The separate compile matrix and standalone host build are independent verification artifacts, not alternative native bundle inputs. Canonical reconstruction rebuilds archive bytes only, never the product. Native manifest SHA256: amd64 `8b78429ba46cb146dae65f147f9fde69d478d81f859b3ff7531b9e4786c26068`; arm64 `2b5d67b90edec6f478462b872eea539c269d9be9fec600adc2227181475a5a6f`.

## Remaining limitations

- Build-input Lstat→Open replacement can block on a substituted FIFO. This reviewed Minor is parked for stable private build-owned regular StageB inputs. No arbitrary-hostile-input safety claim is made; no runtime authority interface was changed.
- The separately reviewed library verifier can accept pinned noncanonical order/tar-mtime variants. Task6 exact canonical reconstruction is stronger for these build artifacts but does not rewrite the installer verifier guarantee.
- Vite retains the existing766.02kB minified single-chunk warning; static/build success is not a performance benchmark.
- Both native Linux architectures: actual install, account/directory permissions, nonroot TTY initialization, service start/stop/boot, old/new binary compatibility, syscall/ACL/proc/cgroup/credential drop and physical durability remain NOT RUN. No target, service, device, account, network/security setting, browser/input device, push or deployment was operated.
- Strict business-HTTPS browser, AX/IME/BFCache, physical device and professional language qualification remain unverified. No new Docker qualification is claimed by this gate. OpenWrt procd/Synology/QNAP adapters remain unimplemented.
-27 modules remain0complete/9partial/18planned-or-frozen. Native delivery is cross-cutting, not module28.

No screenshots, private keys, credentials or program/test binaries are committed. Archived text is UTF-8, deterministic gzip, original/compressed hash verified; raw local logs and generated artifacts remain untouched.
