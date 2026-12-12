# Third-party notices

Vue 3.5.44 and its bundled Vue runtime packages use the MIT licence; the upstream notice is retained in web/public/licenses/Vue-MIT.txt and embedded with the UI. Build-only dependencies remain described in package-lock.json and npm's inventory; this document is not a completed distribution-licence review.

The supplied brand package contains no font binaries. Font-package notices provided with it remain in web/public/brand/licenses. System fallback fonts are used; outlining/final font distribution is still pending.

No Lucky source or code is included. The official ip2region Go XDB binding is now pinned to v0.0.0-20261028042204-6a276cc7c4f9, checksum h1:X3M/RlLEQd7XAR2Y/EnKpObVwdI1HWs+a+pT/2pQwrM=. Its unmodified parser is used under the upstream MIT option; the notice is embedded at web/public/licenses/ip2region-MIT.md and included in candidate archives. The official maker at the same revision is development-only. Synthetic fixtures are project-authored data; upstream geolocation data is not bundled or licensed by this parser notice. Product licence/distribution policy remains undecided before a release.


Internal identity tests/primitives add official golang.org/x/crypto v0.58.0 (Argon2id), x/text v0.43.0 (NFC) and indirect x/sys v0.50.0 under their upstream BSD-3-Clause notices, retained unmodified in docs/reference/licenses/go-x-*-LICENSE.md. The private identity codec is now reachable from core persistence, so its imported modules can enter the management binary even before account-login UI is enabled. Candidate archives now include all three upstream notices, while each actual binary SBOM remains the authority for its platform-selected linked dependencies. No OpenPGP subtree is imported; its unmaintained-package advisory is recorded in evidence/account-password.md and imports are blocked by the quality gate.

## IETF STUN test vectors

Independent interoperability tests reproduce RFC5769 §2.2/§2.3 binary code-component vectors, copyright2010 IETF Trust/Rémi Denis-Courmont. No vector credential is a product credential. Attribution and TLP Revised BSD notice: docs/reference/licenses/IETF-STUN.md. Runtime Binding subset is independently authored from RFC8489; this does not claim full RFC/authentication/NAT qualification.

## Current linked runtime inventory

The concrete linux/amd64 candidate at source d3af10a links 35 third-party Go modules, including Coraza, WebAuthn, PTY, WebSocket and the modified FTP server library. Unmodified upstream root LICENSE/NOTICE/COPYING files and exact versions/hashes are retained in docs/reference/licenses/runtime/inventory.json and copied into the runtime image. This replaces the earlier assumption that only the identity primitives and ip2region were linked. It is evidence retention, not complete nested-component or distribution legal clearance. Re-run scripts/check-runtime-license-inventory.py against each actual binary; changed dependencies require a new inventory.

The FTP replacement is modified project source in third_party/ftpserverlib; its upstream revision, original hashes and patch are retained there. The bundled xterm 6.0.0 notice is retained in docs/terminal/xterm-LICENSE.txt and copied into the runtime image. Debian runtime components retain their image-provided notices; copied CA certificate material retains the source image's ca-certificates copyright. External optional operator-provided executables are not included in this application image.

The native SMB service uses the modified go-filesystems/smb v0.22.0 server in third_party/smb (upstream hashes, BSD-3-Clause license and patch retained there); the linked library also brings quic-go v0.64.1. Happy still uses only its explicit TCP SMB listener; QUIC is not enabled by this change. Unmodified root notices follow, and the version/hash copies remain in the runtime inventory. The independent test clients are not linked in Happy.

### github.com/go-filesystems/smb v0.22.0

```text
BSD 3-Clause License

Copyright (c) 2026, the go-filesystems/smb authors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### github.com/quic-go/quic-go v0.64.1

```text
MIT License

Copyright (c) 2016 the quic-go authors & Google, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
