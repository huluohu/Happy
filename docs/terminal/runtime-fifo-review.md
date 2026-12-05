# Independent FIFO review fix

Baseline reviewed: 86d09f9028a66c3237caf3981a55ecf46a8f86f7.
The independent reviewer supplied TestIndependentProfileFIFORejectedWithoutWriter.
Copied unchanged before reproduction: both executable and directory FIFOs blocked
200 ms before a writer, then were released by the test's owned FIFO cleanup.
Evidence58 reproduces the two actual failures (0.491s), not an EPERM bypass.

The fix opens a retained fd using O_RDONLY|O_NONBLOCK|O_CLOEXEC and also
O_DIRECTORY for cwd. Only then existing strict fstat/program digest/capability,
effective write and owner checks run. No stat→open race or relaxed trust rule.

Evidence59 entire terminalmanager package with -race -count=1 -timeout=45s:
PASS 1.240s including the unchanged test's two cases and existing PTY/WS checks.
