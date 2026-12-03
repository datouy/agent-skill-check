# Security Policy

## Reporting

After the public GitHub repository exists, report vulnerabilities through the
repository's private GitHub Security Advisory form. Do not include live secrets,
production credentials, or exploit payloads in a public issue.

## Threat model

The static scanner treats every skill file, script, rule input, manifest, and MCP
configuration as untrusted data. Static scanning must not import or execute those
files.

Inline suppression comments are not honored in scanned skill content. An
untrusted skill must not be able to silence a security rule that detects its own
content. Rule exclusions belong in the repository-owned
`agent-skill-check.toml`; the resolved policy hash makes those exclusions part
of the audit record.

The behavior evaluator must run only after explicit `--allow-exec`. The canonical
`verify` path requires Docker and applies network, filesystem, capability,
identity, resource, and timeout restrictions described in `README.md`.

Skill test commands and manifests are untrusted. stdout and stderr are captured
through a host-side bounded reader; either stream exceeding 128 KiB terminates
the test and fails it. Docker logging is disabled for test containers. A declared
`stdout_regex` runs in an isolated Python helper process with a one-second hard
deadline, so a catastrophic regular expression cannot stall the main process.
Manifest-wide limits bound regex length and the number and size of literal output
expectations.

The overall deadline covers the root command and descendants that keep inherited
stdout/stderr pipes open. POSIX commands run in a runner-owned session, while
Windows commands use a kill-on-close job object; background descendants are also
cleaned up when the root command exits. Deliberately escaping that process tree is
not a supported isolation boundary, so Docker or a VM remains required for hostile
skill execution.

## Security boundary

Docker is a container boundary that shares the host kernel. It is not equivalent
to a separate VM, microVM, or dedicated execution host. If a skill is already
known to be actively hostile, prefer a disposable VM or hosted execution service
with a stronger isolation boundary.

The `tempdir` sandbox is a disposable filesystem, not a security sandbox. The
`none` sandbox is host execution and should only be used for code the user already
trusts.

The Docker boundary does not cover host-side output handling. The bounded capture
and isolated regular-expression evaluation above apply to Docker, `tempdir`, and
`none` test runs.

## Secrets

Do not put live credentials in skills, test manifests, policy files, fixtures,
benchmark corpora, GitHub Actions, or issue reports. Findings redact MCP secret
values and hardcoded provider-token snippets, but the original files remain
sensitive and arbitrary secret formats may not be recognized for redaction.

## Dependency policy

The runtime package has no third-party Python dependencies. Build and release
tooling is isolated to the `dev` extra. CI builds a wheel and sdist, checks
metadata with Twine, and installs each artifact into a fresh environment before
publication.
