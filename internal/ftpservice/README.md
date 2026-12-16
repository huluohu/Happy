# Passive FTPS first slice, not complete M13

This package integrates the official maintained ftpserverlib0.33.2, with exact
minimal provenance-tracked local source changes in third_party/ftpserverlib.
It is not an independent handwritten FTP parser and is not a full FTP/FTPS module.

Start(ctx,Config,tlsConfig,Authority,Resources) accepts a fixed certificate, separately
provisioned business authentication and opaque private transactional storage.
Neither native paths nor management-session credentials enter this protocol API.
The current real adapter uses the existing owned private-generation VFS, isolated
by service+stable subject; it does not adopt File Browser private blobs or a home
folder. Tests provision fresh private owned files through this production VFS.

Only exact IPv4 loopback listeners are currently admitted. Passive port pool is
explicit,1024..65535 and at most32ports. Clients must upgrade via AUTH TLS before
login, or use configured implicit TLS. Plaintext and anonymous login are forbidden.
Every data connection must use PROT P and resume a ticket minted for the exact
same control session. Same IP and same username do not suffice. Each session has
independent random ticket keys; no tickets persist through Close/restart. Clients
without working TLS session reuse are deliberately unsupported, with no fallback.

The service bounds accepted controls, command length (upstream4KiB), handshake/
connection/idle/total lifetime and VFS transfer time; disables active/FXP, passive
multiplexing, SITE, compression, MFMT, COMB and arbitrary OS permission changes.
VFS metadata writes and transfer Close flush/freeze staged data then publish under
live Access.AdmitMutation. Detected transfer errors/revocation roll back. Like FTP
itself, graceful STOR EOF provides no intended-length proof and is not described
as a verified complete original upload. An explicit binary `ALLO N` on the
authenticated control channel declares the size of one full `STOR` in its current
directory, without preallocating disk. A short or oversized transfer cannot
publish a generation. Directory navigation, another declaration, ABOR and
disconnect discard any unused declaration. REST remains for downloads only;
an unconfirmed upload is not a valid source for a resumed write.
Authority must enforce its own password
hash/attempt budget and constant-work unknown-user handling. The separately
integrated Gateway now provides those checks and private purpose-bound custody. Service.Close cancels/joins controls, data and VFS work.

Actual owned loopback evidence: TLS1.2 and1.3 independent stdlib clients upload and
retrieve exact binary bytes; lawful data sessions report resumed; same-IP other
user and same-username other control tickets cannot disclose a byte; source127.0.0.2
cannot reach the exact127.0.0.1 passive binding; revoke closes a real active upload
without publishing it; stop permits port rebind; a same-certificate/address/store
restart rejects old tickets while a newly authenticated control reads stored bytes.
TLS1.3 client Handshake return alone is not acceptance: tests also observe the
server's real alert/closure and zero application bytes on foreign-ticket attempts.

Unqualified/unimplemented: actual private LAN/public transport, active FTP,
IPv6, broad third-party clients, production persistent TLS custody and real
platform/browser qualification. Real implicit TLS1.2/1.3 control/data proof now
requires first-byte TLS and forbids a plaintext banner with a supplied listener.
Gateway schema26 and typed owner HTTP approval/recovery are separately integrated;
see docs/ftp-management.md for their qualified scope and management UI boundary. Only synthetic local certs/accounts and owned VFS were used. Do not mark
M13 complete from this package or its tests. No deployment, push, real LAN or OS/
network settings change occurred.
