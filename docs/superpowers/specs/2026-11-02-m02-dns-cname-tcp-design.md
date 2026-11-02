# M02 controlled CNAME and TCP DNS closure

Base 0b454e3. Continuous-development authorization covers implementation; no real DNS/network/credentials/publication operations. Only M02.

## Definition and choice
Extend the existing explicit resolver, not OS DNS or a general recursive resolver. Follow at most 8 canonical CNAME edges using the same approved resolver. Support inline chains in any wire order when every answer forms one unique reachable path, and CNAME-only responses followed by another query; reject foreign, ambiguous/coexisting address+CNAME, loops, overlong chains and inconsistent A/AAAA chains. Bind the observed alias sequence as well as complete IPv4 pins to approval/configuration and every renewal. A changed chain with unchanged IP must revoke. Keep original target Host/TLS SNI/verification identity. Cost: chain changes require fresh stop/reapproval; unreachable or ambiguous extra records remain unsupported, while shuffled unique chains are supported. IPv6/mapped/mixed still fail closed, not full compatibility.

UDP TC triggers TCP only after exact ID/opcode/response/rcode/question validation, to exactly the same literal resolver/port. TCP uses a two-byte length, 12..4096-byte bounded frame, exact reads, the same request and shared 750ms query deadline, context cancellation and strict whole-message framing. Truncated UDP bodies may be incomplete; never trust their records. TCP TC/invalid/short/mismatched responses fail closed. No alternate resolver or downgrade fallback.

CNAME owner/target canonical DNS business domains, positive TTL, unique mapping; every edge consumes the depth budget even across packets. A and AAAA must traverse the same chain, including negative terminal AAAA. Negative SOA proof must cover terminal name. Lifetime=min(all alias/address/negative lifetimes,60), with existing overall1600ms resolution budget. All terminal addresses must satisfy existing CIDR/management guards. Management hostname aliases rejected. No backend TCP during preview.

## Full user flow and compatibility
GUI shows original identity, alias sequence, pins and TTL in review and scoped diagnostics with six message-key translations. Raw draft cannot supply trusted aliases; existing owner/approval/unknown receipt/stop-down/failed-latch/TLS rebuild/restart semantics unchanged. Alias-bound current or historical policies require Schema10 because old Schema9 readers ignore unknown fields. Direct-name policies remain Schema9/empty-compatible;4..9read unchanged. All identity/journal/recovery codecs preserve10. Old binaries reject10; compatible backup rollback only. No extra mounts/cgo/Docker-specific product paths.

## Verification
Real owned UDP+TCP DNS peers: inline/follow-up8edges and TTL, unsafe/ambiguous/cycle/depth/negative/A-AAAA disagreement, TCP fragmented frame/wrongID/question/length/TC/timeout/cancel, no TCP for malformed TC. Runtime alias-only rebinding closes WS/WSS; stop and fresh approval recover; original-name TLS remains verified. Actual GUI24preferences and isolated container lifecycle on clean source. One independent review; final full gates. No claims of production custody, public DNS, IPv6, NAS/router/native device or remoteCI qualification.

Sources: RFC1034 https://www.rfc-editor.org/rfc/rfc1034.html ; RFC1035 https://www.rfc-editor.org/rfc/rfc1035.html ; RFC2308 https://www.rfc-editor.org/rfc/rfc2308.html . These describe CNAME processing, TCP framing and terminal-name negative caching. Limits above are product decisions, not RFC requirements.
