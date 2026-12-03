# Changelog

All notable project changes are recorded here. Versions follow semantic
versioning; prerelease labels may be used before the public API is stable.

## Unreleased

- Rework the README around user-facing capabilities, setup, workflows, policy,
  sandbox behavior, and CI integration instead of release audit notes.
- Replace bundled third-party skill excerpts with project-authored regression
  fixtures and document their MIT coverage.
- Bound host-side stdout/stderr capture for all behavior sandboxes; output over
  128 KiB now terminates the test and fails closed.
- Wait for inherited output pipes, enforce the overall deadline on the full
  process tree, and clean up descendants that outlive the tested command.
- Evaluate `stdout_regex` in an isolated helper process with a hard timeout, and
  bound regex and literal expectation sizes in test manifests.
- Disable Docker test logs and document the remaining host-side and container
  isolation boundaries.
- Prepare source and package links for the intended public repository while
  keeping publication and remote creation as separate release steps.

## 0.1.0

- Add one `scan`, `test`, and `verify` CLI contract with stable exit codes.
- Add static scanning, structure checks, Docker behavior evaluation, policy
  discovery, JSON results, a composite GitHub Action, and a pre-commit hook.
