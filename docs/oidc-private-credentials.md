# OIDC private client credentials

Confidential OIDC clients use `--oidc-secrets /absolute/owner-private/oidc.json` at server startup. The flag supplies a path, never a secret. Omit it for providers using token endpoint authentication `none`. No HTTP API, browser form, public configuration export or backup loads or returns this file.

Format (the example is a non-secret placeholder, not usable provider credentials):

```json
{"version":1,"providers":{"provider-id":{"clientSecret":"BASE64_OF_EXACT_SECRET_BYTES"}}}
```

The JSON has exact, case-sensitive keys. The version must be 1, provider IDs must match approved provider IDs, and every secret must be standard Base64. There are at most 16 providers, each decoded secret is 1–4096 bytes, and the file is at most 64 KiB. Base64 is encoding, not encryption.

The operator must supply a regular owner-private file (0600) in an owner-private directory (0700), with supported ancestry, ownership, ACL and descriptor custody. A symlink or unproven custody fails closed before the management listener binds. Use the same approved local private-file provisioning process as identity input; do not put secrets in shell arguments, repository files, logs, HTTP bodies or browser storage. This implementation does not create or save provider credentials for the operator.

The process reads a startup snapshot. Restart after replacing credentials; changing the file while the process runs does not silently rotate them. The Gateway is stopped before the resolver's buffers are cleared. Clearing owned buffers is memory hygiene, not a guarantee of physical erasure of all runtime copies.

The UI's `credentialResolverAvailable` means only that a resolver was installed, not that a particular provider secret exists or that authentication has succeeded. Real-provider compatibility and native-browser redirect/cookie behavior require separate acceptance. This file reader's focused synthetic-file and race tests are not a real-provider or Docker acceptance result.

## Private HTTPS issuer trust (version 2)

Use the same `--oidc-secrets` path for providers using a private CA. The file
remains owner-private and is not accepted through the UI. Version 1 is still
supported with its original format. Version 2 permits a secret, a private CA
policy, or both in each provider entry:

```json
{"version":2,"providers":{"office-idp":{"clientSecret":"BASE64_OF_EXACT_SECRET_BYTES","issuer":"https://login.example.test/oidc","trustRoots":["BASE64_OF_ROOT_CERTIFICATE_DER"]}}}
```

- For certificate trust, supply both the **exact** issuer URL and 1–4 distinct
  self-signed, signing-capable CA roots, each as standard Base64 of binary DER
  (not PEM). The file limit remains 64 KiB. Verify root fingerprints separately.
- That provider's issuer, authorization, token and JWKS endpoints must use the
  same explicit HTTPS authority. Discovery cannot expand the network pins set
  in Happy. Changing the issuer or moving an endpoint to another authority
  refuses login until the configuration matches; there is no silent fallback.
- Only this provider's outbound TLS connections use those private roots.
  System trust is not modified or appended to this provider's private roots.
  Other providers are unaffected. The browser must already trust the IdP's
  origin through its own trusted certificate configuration.
- To replace the secret or roots, use the private-file procedure and restart.
  The root material stays outside state export, admin API, UI and receipts.
