# Security

Please report a vulnerability privately, not in a public issue: use [Report
a vulnerability](https://github.com/forgo/forgo/security/advisories/new)
on this repository's Security tab. Say which library or product it is in,
and the smallest input or steps that show it.

A panic, a hang or runaway memory on untrusted input counts as a
vulnerability in the libraries that read it (YAML, TOML, JSON, Markdown,
grammars and regular expressions).

[products/auth](products/auth/SECURITY.md) is a login server, and says how it
is meant to be safe, and what it leaves to whoever runs it.

Nothing is published yet, so fixes go to `main` only.
