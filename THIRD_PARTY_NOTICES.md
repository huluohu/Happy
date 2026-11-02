# Third-party notices

Vue 3.5.44 and its bundled Vue runtime packages use the MIT licence; the upstream notice is retained in web/public/licenses/Vue-MIT.txt and embedded with the UI. Build-only dependencies remain described in package-lock.json and npm's inventory; this document is not a completed distribution-licence review.

The supplied brand package contains no font binaries. Font-package notices provided with it remain in web/public/brand/licenses. System fallback fonts are used; outlining/final font distribution is still pending.

No Lucky source or code is included. The official ip2region Go XDB binding is now pinned to v0.0.0-20261028042204-6a276cc7c4f9, checksum h1:X3M/RlLEQd7XAR2Y/EnKpObVwdI1HWs+a+pT/2pQwrM=. Its unmodified parser is used under the upstream MIT option; the notice is embedded at web/public/licenses/ip2region-MIT.md and included in candidate archives. The official maker at the same revision is development-only. Synthetic fixtures are project-authored data; upstream geolocation data is not bundled or licensed by this parser notice. Other planned engines remain unintegrated. Product licence/distribution policy remains undecided before a release.


Internal identity tests/primitives add official golang.org/x/crypto v0.58.0 (Argon2id), x/text v0.43.0 (NFC) and indirect x/sys v0.49.0 under their upstream BSD-3-Clause notices, retained unmodified in docs/reference/licenses/go-x-*-LICENSE.md. The private identity codec is now reachable from core persistence, so its imported modules can enter the management binary even before account-login UI is enabled. Candidate archives now include all three upstream notices, while each actual binary SBOM remains the authority for its platform-selected linked dependencies. No OpenPGP subtree is imported; its unmaintained-package advisory is recorded in evidence/account-password.md and imports are blocked by the quality gate.

## IETF STUN test vectors

Independent interoperability tests reproduce RFC5769 §2.2/§2.3 binary code-component vectors, copyright2010 IETF Trust/Rémi Denis-Courmont. No vector credential is a product credential. Attribution and TLP Revised BSD notice: docs/reference/licenses/IETF-STUN.md. Runtime Binding subset is independently authored from RFC8489; this does not claim full RFC/authentication/NAT qualification.
