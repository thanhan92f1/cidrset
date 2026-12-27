# Security policy

## Supported versions

Only the latest released minor version receives fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/thanhan92f1/cidrset/security/advisories/new)
("Security" tab, "Report a vulnerability"). Do not open a public issue for
security problems.

Useful details: affected version or commit, platform and compiler, a minimal
input that triggers the problem (for parser bugs, the exact bytes), and the
observed versus expected behaviour.

You can expect an initial response within a week. Parser memory-safety bugs
are treated as high priority; this library is meant to be fed untrusted input
such as log lines.
