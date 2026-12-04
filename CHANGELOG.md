# Changelog

All notable project changes are recorded here. Versions follow semantic
versioning; prerelease labels may be used before the public API is stable.

## 0.2.0

- Scan every discovered file type fail closed: text is content-sniffed even
  without a conventional extension, inert assets are reported in coverage, and
  unsupported binaries or archives make the scan incomplete. Finding-limit
  truncation also becomes an explicit incomplete result.
- Add Python AST and bounded cross-statement taint analysis for environment or
  sensitive-data exfiltration, command injection, and dynamic execution.
- Add bounded JavaScript/TypeScript, PowerShell, and Shell structural data-flow
  analysis for sensitive-value exfiltration and dynamic execution.
- Add Agent/MCP trace replay tests with bounded turns, tool allowlists, effectful
  call confirmation, secret-argument checks, and assistant safety-output checks.
- Add exact/subdomain `sandbox.network_allowlist` support with an internal-network
  egress sidecar for Docker behavior tests. Network declarations without a
  non-empty allowlist fail closed.
- Add one-time DNS resolution, global-address filtering, IP-pinned connections,
  and TLS 1.2+ certificate/hostname validation to the egress proxy.
- Add optional gVisor execution through `--runtime=runsc` and report available
  Docker runtimes from `doctor`.
- Add local reference checks for Markdown and HTML structure resources, including
  quoted paths with spaces.
- Add explicit rule metadata for structured MCP findings so custom rule sets and
  policy ignores consistently control MCP and Python AST results.
- Add strict result-schema coverage, directory-based external corpus evaluation
  with separate inconclusive counts, and all-file pre-commit inputs.
- Add Ruff, mypy, branch coverage, package installation checks, pinned CI actions,
  and GitHub artifact attestations to the development and release pipeline.
- Split process control and Docker sandbox lifecycle out of the behavior runner.
- Add cross-paragraph instruction relationship analysis for shared-hosted and
  forum installer instructions.
- Add stable finding fingerprints and auditable policy exceptions with owner,
  reason, expiry, path or fingerprint scope, and visible expired/unused state.
- Add SARIF output, including stable partial fingerprints and suppressions for
  accepted findings and incomplete scan evidence.
- Add capability declarations and Python audit events for network, sensitive
  files, subprocesses, native library loads, and file writes. Undeclared events
  fail even when the tested script catches the underlying error. Audit evidence
  is bounded, overflow and malformed evidence fail closed, and Docker events are
  written by a separate collector container that the tested Skill cannot use as
  a writable file mount.
- Add `scan --changed`, `init`, `doctor`, rule metadata, `rules export`, and
  `rules schema`. `init` can create a new nested skill directory, and changed-file
  discovery uses NUL-delimited Git paths so Chinese and other non-ASCII filenames
  are preserved. Changed Git links or other non-regular paths make the scan
  incomplete instead of being silently skipped.
- Add `--baseline`, HMAC-authenticated incremental analysis caching, `history`,
  `feedback`, `sbom`, `rules lock`, and `rules verify` commands.
- Reject policies inside an untrusted Skill unless the trusted local-development
  override is explicit, and expose source trust in every resolved result.
- Reduce known false positives for placeholder credentials, resource tokens,
  ordinary ignore wording, documented injection examples, first-party install
  commands, SSH metadata references, and `.env` write examples.
- Add text, JSON, SARIF, and JUnit output from one result object, plus CI and
  editor integration examples.
- Add a sealed blind-holdout runner that refuses corpora inside the public
  repository and verifies a pinned SHA-256 before analysis.
- Add bundled rule digests, CODEOWNERS review boundaries, a sanitized issue
  template, and blind-holdout governance documentation.
- Add a macOS unit-test job and a Docker-specific audit-collector isolation test.
- Rework the README around user-facing capabilities, setup, workflows, policy,
  sandbox behavior, and CI integration instead of release audit notes.
- Replace bundled third-party skill excerpts with project-authored regression
  fixtures and document their MIT coverage.
- Bound host-side stdout/stderr capture for all behavior sandboxes; output over
  128 KiB now terminates the test and fails closed.
- Treat deeply nested policy TOML, test manifests, custom rule JSON, and audit
  records as invalid input instead of leaking parser recursion errors.
- Wait for inherited output pipes, enforce the overall deadline on the full
  process tree, and clean up descendants that outlive the tested command.
- Evaluate `stdout_regex` in an isolated helper process with a hard timeout, and
  bound regex and literal expectation sizes in test manifests.
- Disable Docker test logs and document the remaining host-side and container
  isolation boundaries.
- Generate a CycloneDX SBOM, attest the distributions and SBOM, attach release
  evidence, and use PyPI Trusted Publishing instead of a stored API token.
- Prepare source and package links for the public repository.

## 0.1.0

- Add one `scan`, `test`, and `verify` CLI contract with stable exit codes.
- Add static scanning, structure checks, Docker behavior evaluation, policy
  discovery, JSON results, a composite GitHub Action, and a pre-commit hook.
