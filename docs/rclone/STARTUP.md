# Trusted startup integration checklist

`cmd/happy/rclone_startup.go` supplies
`configureRcloneStartup(ctx,g,path,sha,provenance) error`; the native main wires it
after opening the Gateway and before serving management HTTP.
All three empty disables this module. Partial inputs, relative/non-clean path,
noncanonical SHA256, invalid declaration text or missing gateway/context fail
before any component starts. It never searches PATH or guesses `/usr/bin/rclone`.
The provenance text is only an operator declaration, not verified attestation.

Native startup contract:

1. Add empty-default `-rclone-binary`, `-rclone-sha256`,
   `-rclone-provenance` operator-only flags. Never accept these via HTTP or UI.
2. Reject presence of any flag, even an explicitly empty value, in healthcheck,
   recovery-inspection and identity-action modes. Existing healthcheck's strict
   flag allowlist already rejects new names; add them to the other conflict gates.
3. After Open succeeds and the original `defer gateway.Close()` is installed,
   call configureRcloneStartup before creating the management HTTP server. The existing loopback listener is
   reserved before state is opened so restored services cannot take its port;
   it does not serve requests before component admission.
   Preserve the original signal/shutdown scope. Gateway owns joining Rclone;
   no second lifecycle owner or independent state open is needed.
4. A configuration error stops startup with the sanitized error. Do not fall
   back to a different binary or silently omit a requested installation.

## This task's actual official source build

No additional download is needed. The already provisioned private artifact is:
an operator-provisioned absolute path supplied with `-rclone-binary`.

SHA256:
`d24792d86f4777f594d50d47df371da5719814fe4b6213f75a44785750923810`

Its recipe was `go install -p 2 github.com/rclone/rclone@v1.76.0`, Go1.27.4,
GOPROXY=https://proxy.golang.org, GOSUMDB=sum.golang.org, a private writable
GOPATH/GOBIN and the existing authorized module/build caches. There was no direct
fallback, mirror, sudo or permission change. The module source sum was
`h1:Gabl7KmhxyOXyMtFNA/s6wZ3LZ/2x0NP7xZLNEW3Guo=` and go.mod sum was
`h1:PoNZIA6Rv+01jY+WxLTz08i/QBEPz/6L5s1aD24Z5tc=`; tag origin
`e982ff36668f5130d94b4f70409babb3d964df42`. See the adjacent evidence directory
for actual registry JSON and `go version -m` output. The source build prints
`rclone v1.76.0-DEV` by upstream default; it is not a vendor precompiled release.
A rebuild on another machine can have a different binary hash and requires its
own verified provisioning record. Neither a typed hash nor declaration text is
by itself proof of trusted origin.

The preinstalled unowned `/usr/bin/rclone` was not used for accepted journeys.
Helper tests alone do not prove product startup. The separate native process
test performs actual local identity initialization, starts the real main, logs
in over owned loopback HTTP and verifies the real component copy. The separate
`scripts/interop/rclone-browser/run.py` verifies the browser's local-copy
review, execution and original result download across an actual native
restart. This does not qualify Docker, external remotes or FUSE.
