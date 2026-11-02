# Managed static-site snapshot slice

Authorized continuation of M02. Test-first implementation, independent review and final regression; no public listener or arbitrary file roots.

- Accept a site identifier only, resolved under the state directory's dedicated sites/<id>. Reject root symlinks, file/directory symlinks, dot paths, nonregular files and hard links on qualified Unix platforms. Use os.Root confinement and handle identity checks, never path-cleaning as a filesystem boundary.
- Build a bounded immutable public-content snapshot: <=128 files, <=2MiB/file, <=8MiB total, <=16 configured static sites. Hash sorted paths/content into the approval-bound SiteDigest; re-read and verify at execution/restart. Content edits require new approval; no live traversal of user files during HTTP requests. Windows static-site runtime stays unavailable pending safety qualification.
- Serve GET/HEAD only, explicit index.html, no directory listing, no absolute-form/Host/encoded traversal, dot paths, backslashes or ambiguous repeated escapes. MIME allowlist, nosniff, restrictive response headers, no cookie passthrough. Content hashes support ETag/304, small bounded single byte ranges, finite HTTP/connection budgets.
- Extend GUI/shared payload and six keyed locales; show content identity and limits. Retain preview/apply/readback/disable/restart through the same gateway. Add lifecycle, content conflict, traversal/encoding/symlink/root-swap/hardlink/cache/range/resource regressions and CI coverage. Verify locally; remote CI and all27-module completion remain pending.

Implementation/review completed for the bounded managed-snapshot slice. Review identified and corrected a directory identity race with a failing-then-passing deterministic test. Native Windows serving remains explicitly unavailable. Evidence: docs/evidence/static-sites.md.

Additional OS contract regression found that Go Root.OpenFile resolves in-root symlinks despite O_NOFOLLOW. Final implementation uses before/opened/after identity checks within pinned roots plus nonblocking opens; it does not claim kernel no-follow enforcement. The direct symbolic-open and FIFO tests now pass.
