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
content. A policy inside the Skill is not authoritative by default. Rule
exclusions belong in a policy above the Skill or an explicit external policy;
the resolved policy hash and `source_trust` classification make those choices
part of the audit record. `--allow-local-policy` is a trusted local-development
override. An accepted finding requires an explicit owner, reason, expiry, and
path or stable fingerprint scope. Expired exceptions fail closed.

The behavior evaluator must run only after explicit `--allow-exec`. The canonical
`verify` path requires Docker and applies network, filesystem, capability,
identity, resource, and timeout restrictions described in `README.md`.

Python behavior tests also load a read-only `sitecustomize` audit hook. The hook
records attempted network connections, sensitive file access, child processes,
native library loads, and file writes, then compares those events with the
manifest's `capabilities` object. A handled exception with exit code zero does
not hide an undeclared capability. This is an application-level check: it does
not intercept arbitrary native syscalls and can be bypassed by modes such as
`python -I`. Audit evidence is bounded; reaching the event limit fails closed.
Docker or a VM remains the containment boundary.

When a manifest declares `network=true`, the policy must also provide a non-empty
`sandbox.network_allowlist`. The test container joins only an internal Docker
network. A separately started proxy container is the sole process on both that
network and Docker's outbound bridge, and it permits only exact allowlisted hosts
and their subdomains. Requests are bounded to 64 KiB of headers and 1 MiB of body;
chunked request bodies are rejected. Applications that do not honor proxy
environment variables cannot reach the Internet directly from the internal
network, so a missing or failed allowlist produces incomplete evidence.

For each egress request, the proxy resolves the allowed host once and rejects the
request if any resolved address is private, loopback, link-local, metadata, or
otherwise non-global. It connects to the validated IP rather than performing a
second DNS lookup. HTTPS requests use TLS 1.2 or newer with certificate and
hostname verification; CONNECT validates the target certificate before opening
the tunnel. Allowlist matching does not override address or TLS validation.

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

The optional `gvisor` backend passes `--runtime=runsc` to every Skill, proxy, and
collector container. The code path and runtime propagation are tested, but a host
without a registered `runsc` runtime cannot provide gVisor evidence. A real gVisor
job must run on a dedicated Linux runner or host. gVisor reduces shared-kernel
exposure but is still not a substitute for disposable infrastructure in every
threat model.

The `tempdir` sandbox is a disposable filesystem, not a security sandbox. The
`none` sandbox is host execution and should only be used for code the user already
trusts.

The Docker boundary does not cover host-side output handling. The bounded capture
and isolated regular-expression evaluation above apply to Docker, `tempdir`, and
`none` test runs.

Docker audit events are delivered over a private internal network to a separate
collector container. The skill container does not mount or receive the event file
path, so it cannot truncate or replace the evidence collected so far. Linux CI
verifies that a container process can record and enforce a sensitive-file event;
the event file is read after the containers exit and is not retained afterward.

## Secrets

Do not put live credentials in skills, test manifests, policy files, fixtures,
benchmark corpora, GitHub Actions, or issue reports. Findings redact MCP secret
values and hardcoded provider-token snippets, but the original files remain
sensitive and arbitrary secret formats may not be recognized for redaction.
`agent-skill-check feedback` omits snippets and target paths and redacts common
credentials, but every generated issue draft still requires human review.

The analysis cache stores bounded finding metadata in a user-selected trusted
directory outside the scanned target. Entries are HMAC authenticated and keyed
by content, rule digest, ignore configuration, and tool version. A modified or
stale entry is ignored and recomputed. The cache key is not a substitute for
filesystem permissions on the cache directory.

## Dependency policy

The runtime package has no third-party Python dependencies. Build and release
tooling is isolated to the `dev` extra. CI builds a wheel and sdist, checks
metadata with Twine, and installs each artifact into a fresh environment before
publication.

Release builds generate a CycloneDX SBOM and GitHub artifact attestations for the
wheel, sdist, and SBOM. PyPI publication uses OIDC Trusted Publishing and does not
store a PyPI API token in the repository.
