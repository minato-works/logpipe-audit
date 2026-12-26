# Security Policy

logpipe-audit is alpha software. It runs locally, has zero dependencies
(Python 3.11+ standard library only), and never sends your
configuration files anywhere; auditing a config cannot leak it
through this tool.

## Reporting

- Do not post secrets, tokens, hostnames, or tenant identifiers in
  issues. Findings never need them; redact configs first
  (see CONTRIBUTING.md).
- For a suspected vulnerability in the tool itself, open an issue
  describing the impact and a minimal reproduction with all
  sensitive values removed. There is no separate security mailbox
  yet; if a report cannot be described safely in public, say so in
  the issue without the details and a private channel will be
  arranged.
- Only the latest release is supported. The PyPI release may lag
  `main`; check CHANGELOG.md for unreleased fixes.
