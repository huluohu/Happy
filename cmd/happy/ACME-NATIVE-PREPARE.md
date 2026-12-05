# Native key-only ACME preparation command

**Limited preparation command, not a first-install wizard or usable issuer.**
It consumes an already safely provisioned external native master and strict
private configuration. It does not generate the master, authenticate the claimed
owner, enroll a recovery store, install an issuer, contact a CA, issue/renew a
certificate, restore authority, or deploy TLS.

## Prerequisites

- Supported Linux native custody: owner-private directory, private files and
  ancestry/ACL checks accepted by the existing Vault; no permission fallback.
- An existing owner-private external master file in the original native master
  format, outside the new Vault directory. Master generation/provisioning is not
  supplied by this command.
- A separate strict canonical private configuration file as documented in
  `docs/acme/NATIVE-PREPARE.md`. Current CA/source constraints remain local
  `.test` and loopback; this command does not qualify public production ACME.
- A real controlling terminal. Piped stdin, an injected file path or a web
  request cannot replace `/dev/tty` confirmation.
- Review the claimed owner/epoch, identity epoch, source, trust and paths in the
  trusted config. They bind uninstalled material only. They are not proof of an
  existing account, issued session, or permission to install or sign.

## Invocation

```
happy --acme-prepare-input=/absolute/private/prepare.json
```

This is an exclusive mode: no other explicit flags, positional arguments or
repeated preparation flag are accepted, including otherwise empty/false flags.
A preparation flag after a positional argument or `--` is rejected rather than
falling through into ordinary service startup. Ordinary file-path substrings
are not interpreted as this reserved flag.

The command opens its fixed controlling terminal before reading private input
or taking custody. It emits a public plan (installation ID and config digest),
then requests the exact plan ID on that terminal. The notice explicitly says
**key-only, uninstalled, no issuance or account authorization**. Any other line,
EOF, overlong input, cancellation or the two-minute interaction limit cancels.
The old identity command uses the same bounded exact-ID reader with its own
unchanged prompt and expiry.

On confirmed success, the command creates a new key-only Vault with one account
and one leaf key, writes the fixed private `native-prepared.json` receipt and
returns `key-only`. It closes before exiting; no enrollment was performed, so
subsequent key-only reopening does not bypass enrolled restart restrictions.
The future long-lived service must perform its separately approved same-process
enrollment and formal issued-owner installation checks.

A failed review-output write causes no preparation. If the output writer returns an error after preparation, the command returns
`outcome_unknown`; successful durable material may already exist. A Unix pipe
closure or process interruption can terminate the process before it reports
that error. Missing final output is also an unknown outcome, not a successful
operation or permission to retry. No global SIGPIPE policy is changed.
Partial preparation remains incomplete and is preserved. Neither this command
nor retries delete, overwrite, re-create, re-enroll or silently unlock existing
material. Do not treat a missing final stdout line as permission to repeat a
write. A repeated command against existing material is rejected.

## Qualification boundary

Author evidence uses exact-source targeted race tests at the unchanged 90-second
bound, actual controlling PTYs, cancellation, output faults and selected original
identity/health/provider regressions. A standalone built binary is also exercised
through a real controlling PTY. These are not Docker, whole-product, a first
installation wizard, formal ACME enrollment, public signing or TLS deployment
acceptance. The earlier positional-fallthrough candidate is retained as a real
failed security regression, not silently relabeled passing. Independent review
of the corrected candidate is required before integration.
