# Optional Happy loopback ingress adapter

HAProxy3.4.7 LTS is a separate TCP process using the Docker Official Image, pinned by immutable multiarch index. Upstream source: https://www.haproxy.org/download/3.4/src/haproxy-3.4.7.tar.gz ; checksum ccfd342f3724c2cd659574044d788f44e20b212467c6bd5edbbfc517a2775dca (matches the official image build metadata and downloaded bytes). Full upstream LICENSE is preserved beside this notice; it describes GPL/LGPL and the OpenSSL exception. Base-image Alpine/musl/OpenSSL and other package notices remain upstream image responsibilities; the OS scan is not a C-source or license audit.

Happy does not redistribute a prebuilt HAProxy image in the source ZIP. Operators build/pull the upstream component explicitly through the opt-in profile. No HAProxy source is copied into the Happy Go core, and no process credentials/state or admin socket is shared.

Fixed configuration documentation: docs/loopback-ingress.md. Exact image/platform and scan scope: docs/evidence/loopback-ingress/. This profile is TCP/HTTP/WS only, not generic UDP, public TLS/ACME or a backend firewall.
