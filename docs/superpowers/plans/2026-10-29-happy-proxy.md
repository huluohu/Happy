# Happy secure proxy continuation

Goal: clear the known compiler security gate, harden OS boundaries, then add a working loopback HTTP reverse proxy through the existing gateway and GUI.

Spec: existing design-summary.md, acceptance.md and parent continuation authorization.

1. Fetch official Go1.27.3 darwin/arm64 archive into /tmp, verify published SHA256, use absolute SDK commands through a project wrapper without altering PATH/global Go. Verify release-policy and vulnerability fix sources. Update version pins and scanner compatibility; run complete checks and actual current DB scan. Preserve the previous failed report as history.
2. Write Windows lock tests first. Add an exclusive no-sharing Windows file handle adapter; keep OS credential/durability behavior explicit and separate cross-compilation from actual Windows runtime. Add Windows test job without claiming it has run remotely.
3. Test concurrent conflicting approvals, actor/session changes, original-receipt replay, malformed persisted state, manager address exclusion, and no AI write path. Fix any independent review findings using regressions.
4. Add Kind=tcp/http (missing legacy kind=tcp) to the same Spec. HTTP listens only on literal loopback high ports and proxies only to explicit literal loopback target through a fixed transport; never forward arbitrary client Host/URL/CONNECT to other destinations. Bound headers, timeouts and global concurrency. Native HTTP forwarding is isolated from management origin/credentials. Persist desired intent before activation, verify startup before final success; protocol changes require rebinding with safe failure semantics. Use real HTTP upstream + real proxy response tests, strict gateway conflicts, restart and cancellation tests before implementation.
5. Extend the existing service form/select and six dictionaries, not a parallel settings system. Actual API and typed plans remain shared. Add module scope/evidence/next gaps, lint/typecheck/unit/build, race, govulncheck, compile matrix and feasible browser checks. Stop temporary listeners. Commit coherent local changes and sync exact project; no remote/publish.

Review focus: management-origin credential separation, same-address protocol transitions, unknown outcomes, target cycles/self-target, disk failures, Windows sharing/flush semantics, concurrent approval winner, and assistant remaining test-readonly.
