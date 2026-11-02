# Public DER certificate input

Authorized continuation from stable58bebae while the IPDB visual pilot waits independently. Choose the already-planned M05 other-format slice before new DDNS provider execution: this reuses the actual approval/persistence/read/export chain without new credentials, DNS mutation, network exposure or trust changes. DDNS remains in the full ledger.

## Approach and boundaries

Use Go crypto/x509 exact single-certificate DER parsing through the current bounded certificate validator, and encoding/pem to represent that DER certificate as canonical public PEM. Alternatives: persisting a second binary representation would require schema/migration/export policy changes; browser-only conversion would omit non-GUI callers and truthful input evidence. Chosen approach keeps storage/export PEM-only and no new dependency/schema. This is the implementer's technical choice under existing full-development authorization, not a separate user preference.

API keeps legacy pem strings and adds explicit der base64 input, exactly one non-null field; both/none fail. Standard canonical base64 only, DER1..16384 bytes, one exact ASN.1 certificate, no trimming/trailing/concatenated objects/keys/CSR/PFX/PKCS7. Existing PEM64KiB/eight-cert strict behavior and exact original PEM byte identity unchanged. DER normalization yields PEM CERTIFICATE armor; fingerprint per certificate is SHA256 DER. A DER inspection additionally reports inputFormat=der and inputSHA256 for original bytes; report.sha256 continues to identify the canonical PEM material that preview/storage/export use. The UI says conversion/export semantics explicitly. A saved inventory read reports its stored PEM, not an invented original upload provenance.

No private keys accepted, logged or echoed. Invalid binary input receives generic existing errors. Public single-certificate conversion does not establish trust, possession, chain completeness or deployment. Expired/future public diagnostic material keeps existing truthful reporting.

## Interface and interaction

Gateway methods InspectDERPublicCertificate(Principal, []byte, hostname) and PreviewDERPublicCertificate(Principal,name,[]byte,enabled) use the existing typed auth/object/preview/version/expiry/idempotency/execute/recovery owners. DER read normalization occurs inside core certificate admission; write wrapper performs bounded armor conversion, while actual x509 parsing remains inside the existing preview budget/ACL path. HTTP admission remains before bounded JSON/base64 decode.

CertificateView adds a native PEM/DER format select, native file input .pem/.crt/.cer/.der,16KiB DER vs64KiB PEM limits, and shared bounded byte-to-request helper. Never decode binary through File.text(). Changing format invalidates current read/preview, preserving input ownership and unknown receipts. Six keyed locales and four existing themes, no application of the unapproved IPDB visual pilot.

## Acceptance

Synthetic-only actual DER inspect→approval preview→explicit execute→read→PEM export/download and restart. Compare exact DER and canonical PEM hashes independently. Reject malformed/trailing/concatenated certificate/private-key/wrong-container data, ambiguous/noncanonical base64, overlimit sizes, unauthorized/object-scoped actions; preserve cancel/stale/unknown safeguards through shared contracts. Tests and local browser evidence, independent review and final gates required. Remaining PFX/PKCS7/path/vault/ACME/provider/platform work stays explicit.

Sources: official https://pkg.go.dev/crypto/x509#ParseCertificate and https://pkg.go.dev/encoding/pem#EncodeToMemory, checked2026-10-29 against isolated Go1.27.3.
