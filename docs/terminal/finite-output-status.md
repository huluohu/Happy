# Finite-output status correction

Independent change after 86d09f9, not part of FIFO descriptor review.
A finite approved command can exit before its first ticket is attached. Runtime
retains bounded final output until explicit attachment or 30-second expiry,
but core status previously labeled it `closed`, preventing a faithful UI from
connecting. Evidence50 demonstrates this mismatch with real `/usr/bin/printf`.

`ready` now means the original session's output stream is attachable, not that
the child is necessarily still executing. `closed` is returned when explicitly
closed/revoked, or after the attached stream's process exit. There is still one
ticket/attachment and no reconnect. No process is restarted to read output.

Evidence51 targeted core terminal race PASS4.306s. Evidence61 logs the actual
serialized TerminalStatus DTO and tests final PTY output through its single
attach. This does not change the DTO shape or schema31.
