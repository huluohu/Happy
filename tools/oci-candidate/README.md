# Local OCI candidate archive assembler

This separate Go module assembles an **unqualified linux/amd64 local image archive** from already prepared inputs. It does not build Happy, run Dockerfile stages, install or contact a daemon, create namespaces, start containers, pull or push a registry, or certify a product release. All operations in the tool are local file reads plus creation of a new output archive (0600, exclusive creation). No overwrite of an existing output is allowed. A failed write may leave an incomplete output; an error is never a qualification receipt.

Production code is the independently reviewed assembler. `main.go` SHA256: `4c211d4682df986b7be3c80c316001f3b421d82c8e7d654b78205c5f8cab13b3`; `policy.go`: `6e421587aa56963ae51417a61e14634ecfc89784bb9131e82685a0ac4447aeff`. The SDK is pinned to `github.com/google/go-containerregistry v0.22.1` in this module's `go.mod/go.sum`; no change to Happy's application dependencies is needed.

## Required immutable inputs

1. **Official base archive.** Resolve the root Dockerfile's pinned Debian `trixie-slim` index `sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4` to its linux/amd64 image, using a trusted registry client in an explicitly authorized acquisition step. Retain the index/platform manifest and checksums. Export that exact image to a local Docker archive. The assembler independently enforces its config digest `sha256:394ffa2d2ac8f5c9f45148f22bad3587429bceb19c93b88e8595f1e3f7892853` and single compressed layer digest `sha256:6fc242d221a673263eabd14a9ad9584d3177c96e5cb504c891497338e2f912f5`. A platform match or file called “pinned” is insufficient. A future Dockerfile base change needs a separately reviewed pin update; do not edit pins merely to make an unknown archive pass.
2. **Happy runtime layer tar.** Build the exact source revision's frontend and CGO-disabled linux/amd64 Happy binary with the root Dockerfile's toolchain inputs. Preserve the build logs and test results. Package the binary, public CA bundle, and notices only. This assembler does not execute those build steps or independently establish source-to-binary provenance. Keep all input files immutable until assembly and verification finish.
3. **`runtime-file-manifest.json` beside the layer.** This is a closed content inventory, not a way to authorize arbitrary paths. It declares the source revision, regular-file size/SHA256/mode/UID/GID and private data directory. All regular files must be `/usr/local/bin/happy`, `/etc/ssl/certs/ca-certificates.crt`, or under `/usr/share/doc/happy/`. The complete parent-directory set must be present. Directory headers may have one standard trailing slash. No duplicates, traversal, links, devices, PAX metadata, setid bits, whiteout path components, or extra directories are accepted. Runtime files are root-owned 0644 except the binary (0755); `/var/lib/happy` is 10001:10001 0700; other directories are root-owned 0755.
4. **Public CA provenance.** Obtain `etc/ssl/certs/ca-certificates.crt` and its package copyright from the original Dockerfile's pinned official Go builder image, not the host trust store. Retain and verify the image index → platform manifest → compressed layer → exact member chain. The historical verified Go CA layer is `sha256:338554e9113fa6731ba588cb8f45e85b3e3fe7ada531ee7d7b0bc9291d616727`. The runtime manifest binds the bytes; the assembler does not derive CA provenance from the free-form `CA_source` description.
5. **Notices.** Include `THIRD_PARTY_NOTICES.md`, Go/Vue/xterm/CA notices, brand/database notices and all required dependency notices from the exact candidate's lockfiles and checksum-verified dependency sources. The mandatory Go runtime inventory is `usr/share/doc/happy/licenses/go/runtime/inventory.json`, shaped as `{"modules":{"module/path":{"version":"vX.Y.Z","files":{"relative/NOTICE":"lowercase-sha256"}}}}`. Each actual linked module reported by the binary's Go build information must have a matching original module version and existing matching notice bytes. The assembler checks this relationship, not legal sufficiency or full frontend/transitive license coverage. Do not silently copy notices from a different checkout/dependency version.

Minimal manifest shape (hashes/paths below are illustrative, not executable inputs):

```json
{
  "source_revision": "40-lowercase-hex-source-commit",
  "files": {
    "usr/local/bin/happy": {"bytes": 123, "sha256": "64-lowercase-hex", "mode": "0o755", "uid": 0, "gid": 0}
  },
  "data_directory": {"path": "var/lib/happy", "uid": 10001, "gid": 10001, "mode": "0700"},
  "CA_source": "verified pinned official builder layer and member",
  "container_runtime_tested": false
}
```

The real manifest must include the full required inventory described above; this abbreviated example is deliberately rejected. Never include state, passwords, tokens, private keys, operator input, private accounts, home directories, build caches, `.git`, or fixture credentials. Do not commit base/runtime/archive binaries to source control.

## Local use

From this directory, with Go 1.27.4 and the pinned module dependencies already available:

```sh
go test ./...
go vet ./...
go build -trimpath -o /tmp/happy-oci-candidate .
/tmp/happy-oci-candidate \
  -base /absolute/owned/base.tar \
  -layer /absolute/owned/runtime-layer.tar \
  -revision FULL_40_HEX_SOURCE_REVISION \
  -out /absolute/owned/new-unqualified-candidate.tar
```

The command has no network acquisition step. Use `GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off` when running with an already populated, independently verified dependency cache. Dependency installation is separate from assembly and subject to the operator's permissions.

The output's non-root user, working directory, SIGTERM, entrypoint, default HTTP healthcheck, default command and exposed port match the reviewed Dockerfile contract. It contains explicit `unqualified-no-container-runtime` and `daemonless-local-archive-not-Dockerfile-stage-execution` labels. The tool reopens and validates the resulting archive before reporting config/manifest digests. Default HTTP probing is not automatic HTTPS probing: deployments using explicit management HTTPS need a corresponding public-CA/origin probe configuration without private-key access.

## Explicit real-fixture tests

The default suite runs lightweight synthetic cases; real-input tests explicitly skip unless their environment paths are supplied. Those skips are not evidence that a real image passed. All fixture paths point to owned local files; no workstation-specific path or real account is embedded in tests.

```sh
export HAPPY_TEST_PINNED_BASE=/absolute/owned/base.tar
export HAPPY_TEST_OCI_LAYER=/absolute/owned/runtime-layer.tar
export HAPPY_TEST_OCI_MANIFEST=/absolute/owned/runtime-file-manifest.json
export HAPPY_TEST_OCI_REVISION=FULL_40_HEX_SOURCE_REVISION
go test -race -count=1 -timeout=30s \
  -run 'TestIndependent(RealOld|Member|ActualEntry|Missing|Closed|Malicious|WrongBase|Runtime)|TestCandidate|TestInvalid|TestRealTarball' ./...
```

The real layer must be a valid candidate with at least one linked dependency and its notice inventory. The missing-notice negative case removes one actually linked module's notice, synchronizes the file manifest and directory closure, and requires failure specifically in the linked-notice check, not an unrelated missing-manifest error.

An optional **non-race** reconstruction test writes a temporary archive and compares its complete manifest digest to a supplied known reference. `runtime-file-manifest.json` must be beside the layer for the CLI contract:

```sh
export HAPPY_TEST_OCI_REFERENCE_ARCHIVE=/absolute/owned/reference-unqualified.tar
export HAPPY_TEST_OCI_REASSEMBLE=1
go test -count=1 -timeout=40s -run TestIndependentActualReassembly ./...
```

Do not combine large-image gzip reconstruction with race instrumentation. The reviewed historical 43 MB image passed separate focused race and normal reconstruction; a prior combined 60-second race run timed out during SDK gzip and is not a success. None of these tests loads or runs a container, proves real bridge/UID/mount behavior, or substitutes for complete Happy/backend/frontend/platform acceptance.
