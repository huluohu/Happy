# Happy native package for fnOS

This directory supplies first-install **x86-64** package metadata and a separate
host-side custody preflight. It does not install or sign a package, or provision
an account on fnOS.

1. In an isolated build directory, initialize the official native package
   template with `fnpack create Happy --without-ui true`. Retain the official
   template layout and use an explicitly reviewed release version.
2. Generate the three Happy-owned metadata members into the project:

   ```sh
   # FPK_PROJECT is the new, isolated Happy project root.
   # HAPPY_VERSION is the independently reviewed numeric release version.
   for member in manifest config/privilege config/resource; do
       python3 packaging/native/fnos/render-project-metadata.py \
           "$HAPPY_VERSION" "$member" > "$FPK_PROJECT/$member" || exit 1
   done
   ```

3. Stage the exact approved Linux x86-64 executable as `app/bin/happy` and
   its runtime notices under `app/share/happy/notices`. The resulting installed
   executable path is `$TRIM_APPDEST/bin/happy`. Keep installed target, application
   state (`TRIM_PKGVAR`), configuration (`TRIM_PKGETC`) and the separately
   authorized user-files location distinct. Do not ship data or credentials.
4. Before building, replace the scaffold's lifecycle scripts with independently
   reviewed Happy hooks. In particular `cmd/main` must supervise the exact
   non-root Happy instance for `start`, `stop`, and `status`; generic scaffold
   success stubs are **not** an acceptable package input. No auto-start, gateway
   forwarding, root privilege, package-created share, external port, or UI
   launcher is inferred by this metadata. Only after complete launch/hook review,
   use the official `fnpack build --directory "$FPK_PROJECT" --nosign` for a local
   debugging package; unsigned output is not an App Center deliverable.

`installer-input-preflight.py` checks independently reviewed, already-staged
paths, with optional exact executable SHA, byte count and architecture. It
does not authenticate the platform manager or verify physical mount independence.
Do not put it in `install_init`, which runs before new files have been applied.

References: [fnpack CLI](https://developer.fnnas.com/docs/cli/fnpack/),
[application framework](https://developer.fnnas.com/docs/core-concepts/framework/),
[manifest](https://developer.fnnas.com/docs/core-concepts/manifest/),
and [privilege configuration](https://developer.fnnas.com/docs/core-concepts/privilege/).
