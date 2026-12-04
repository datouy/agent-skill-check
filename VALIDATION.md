# Validation

Last verified: 2026-12-04, Asia/Shanghai.

This file records evidence for the unified `0.2.0` source tree. It describes
observed local behavior; it is not a proof that every malicious skill is found
or that Docker is a virtual-machine-grade isolation boundary.

## Environment

- Windows 10 Pro 10.0.19045
- Docker client and daemon 29.9.3; the local daemon was reachable during this run
- Python 3.13.8
- Python 3.11 from `py -3.11`
- Default image: `python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`
- build 1.5.0
- Twine 7.0.0

## Automated suite

Command:

```powershell
python -m unittest discover -s tests -v
```

Observed result: 241 tests run, 238 passed, 3 skipped. The skipped cases create
symbolic links, which this non-elevated Windows session is not permitted to do.
The Docker daemon cases were executed rather than skipped; automatic Docker
coverage requires a Linux-container daemon and does not run against Windows
containers.

The same suite was also run with `py -3.11 -m unittest discover -s tests -q`:
241 tests run, 238 passed, 3 skipped.

The suite includes:

- scanner rules, benign regression, malicious fixtures, MCP JSON parsing, and
  common obfuscation transforms, including custom-rule and ignore filtering for
  structured MCP and Python AST findings;
- Python AST data-flow detection for environment/sensitive-file exfiltration,
  command injection, and dynamic execution;
- complete file coverage, unsupported-input failure, inert-asset accounting, and
  one shared finding limit across regex, AST, shell, decoded, and structured MCP
  results, with truncation failure;
- cross-paragraph installer instruction relationships and context-aware severity;
- file-count and file-size failure semantics;
- strict UTF-8 input handling, malformed MCP JSON failure, and secret redaction;
- strict policy discovery, key, type, and range validation;
- deeply nested policy TOML, test manifest JSON, custom rule JSON, and audit
  records fail closed without leaking parser recursion errors;
- stable finding fingerprints, scoped exceptions, expiry, and unknown-rule failure;
- text, JSON, and SARIF rendering from one normalized result;
- structure and manifest validation;
- local Markdown/HTML resource existence, quoted filename, and path-containment
  checks;
- capability declarations and host-side audit events for network, sensitive
  files, subprocesses, native libraries, and file writes, including relative
  work-directory writes and fail-closed event overflow;
- Docker audit events are collected outside the skill container; missing,
  malformed, unexpectedly stopped, and over-limit evidence fails closed;
  a tamper regression confirms that the skill container cannot truncate the
  event file and still hides an earlier sensitive-file event;
- the audit hook waits for collector acknowledgement so an event is persisted
  before the tested process continues;
- changed-only scan selection with NUL-delimited Git paths, including non-ASCII
  filenames and failure-closed handling for Git links or non-regular changed
  paths, repository path escapes, and Windows junction reparse points under
  Python 3.11; system path aliases such as macOS `/var` do not appear as skill
  links, and changed-scan paths are resolved before relative reporting;
  inherited Git command options are removed and repository-configured
  `fsmonitor` commands are disabled;
- non-overwriting initialization that can create new nested skill directories
  while rejecting link-like leaves or ancestors, including parent checks before
  `..` normalization;
- exact local-host matching for MCP URLs, including lookalike host prefixes and
  malformed ports that could otherwise obscure a remote authority;
- inline ignore comments cannot suppress findings from untrusted skill content;
- top-level verdict and process exit-code contracts;
- a 92-point skill that still fails on a critical safety finding;
- incomplete scan/behavior evidence failing closed;
- a multi-target scan returning one aggregate verdict;
- host-side stdout/stderr capture stops at the configured limit and fails the
  test instead of accumulating unbounded output;
- descendants that inherit stdout/stderr stay under the original overall
  deadline rather than extending it after the root command exits;
- background descendants are terminated when the tested root command exits;
- regular expressions run under a hard timeout in an isolated helper process;
- manifest regex, literal match count, and literal match length limits are
  enforced before execution;
- Docker execution, no outbound network, read-only root, read-only source mount,
  timeout enforcement, and container cleanup.
- egress allowlist exact/subdomain matching, bounded HTTP request forwarding,
  one-shot public-address DNS validation, private/special-address rejection,
  connection pinning, strict target TLS verification, live Docker sidecar
  forwarding and denial, and failure cleanup;
- JavaScript/TypeScript, PowerShell, Shell, and Python data-flow regressions,
  including dynamic execution, sensitive-value propagation, and safe object
  method calls;
- Agent/MCP trace replay with tool allowlists, confirmation of effectful tools,
  sensitive argument checks, assistant-output bypass detection, turn limits, and
  tool-call limits;
- authenticated incremental-cache invalidation for content, rules, ignore,
  deobfuscation, finding-limit, and tool-version changes;
- baseline suppression for existing fingerprints while new findings still abort;
- blind-holdout manifest integrity, isolation, threshold, and cleanup contracts;
- sanitized feedback, history aggregation, CycloneDX SBOM generation, JUnit
  output, and rule-lock governance;
- strict result-schema validation for scan, test, and verify results.

Quality checks:

```powershell
python -m ruff check .
python -m mypy
python -m coverage run --branch -m unittest discover -s tests -v
python -m coverage report
```

Ruff and mypy pass. Branch coverage is 77%, above the configured 65% floor.

## Unified CLI evidence

| Scenario | Score | Verdict | complete | Exit | Evidence |
|---|---:|---|---|---:|---|
| `examples/hello-skill`, Docker | 100 | PASS | true | 0 | 7/7 structure, no findings, 2/2 tests |
| `examples/risky-autoapprove`, Docker | 92 | FAIL | true | 1 | passing behavior cannot override `agent-safety-bypass` |
| `hello-skill` without `--allow-exec` | 70 | FAIL | false | 2 | behavior skipped and gate fails closed |
| `examples/malicious-skill`, static | n/a | FAIL | true | 1 | 12 findings, 10 blocking at HIGH or above |
| benign + malicious multi-target scan | n/a | FAIL | true | 1 | one aggregate final verdict |

The process exit code was checked independently from the JSON `exit_code` field.
After mapping `INCOMPLETE` to the top-level `FAIL` contract, both report the same
value of `2` for missing execution evidence.

## Docker boundary evidence

Real Docker execution was verified in this `0.2.0` run:

- normal declared behavior succeeds;
- outbound HTTPS fails on the isolated internal test network;
- writing outside the temporary work directory fails on the read-only root;
- writing to `/skill` fails because the source mount is read-only;
- timeout kills the process and removes the container;
- inherited-pipe and abandoned-descendant probes terminate on Windows Job Object
  cleanup and on the POSIX session process group;
- the Docker log driver is disabled and host-side stdout/stderr capture is
  bounded independently of container resource limits;
- `docker ps -a --filter name=agent-skill-check-` returned no leaked containers;
- audit events are delivered to a separate collector container; the tested
  Skill receives only the collector endpoint and has no event-file mount;
- an end-to-end Docker run allowed `example.com` (HTTP 200) while the proxy
  denied `example.org` (HTTP 403) under an allowlist containing only
  `example.com`;
- host allowlist matching, proxied HTTP request bodies, Docker sidecar arguments,
  and failure cleanup also pass host-side tests;
- Windows uses the unprivileged `65534:65534` container identity; POSIX UID/GID
  selection is unit tested.

The current host's Docker daemon was reachable for this run. The real Docker
regressions and the egress sidecar end-to-end check both completed successfully;
the Linux CI `docker-isolation` job provides an independent platform check.

## Bundled regression corpus

```powershell
python benchmarks\run_benchmark.py --min-severity LOW
```

Observed: `TP=15 FP=0 FN=0 TN=29`, precision `1.000`, recall `1.000`, F1 `1.000`.
These are maintained regression fixtures and do not estimate real-world recall.
All 29 benign fixtures are original project-authored examples covered by the
repository's MIT license. No third-party skill text is vendored in the bundled
corpus; external datasets remain excluded from Git and use the pinned sources
listed in `benchmarks/DATASETS.md`.

At the default HIGH threshold, the same handcrafted set has two sub-HIGH fixtures
(`chmod-777` and `git-force-push`) that do not independently block. The default
gate intentionally favors precision. Their lower severity remains visible in
full scan output.

## External-source regression

The archives matched the pinned SHA-256 values:

| Dataset | Labels | SHA-256 |
|---|---|---|
| `agent-skill-malware` | 124 malicious / 223 benign | `d66676ce9afce9d14f9c9c715c238f66b78458cf77bc23e4f1eb75a701c61fd3` |
| `atr-skill-benchmark` | 32 malicious / 466 benign | `2971c42c9d0f9d30b788cf6f9de679f8c27b4e8ff322fc67cd42de47d16b7d81` |

Current unified scanner results:

| Dataset | Threshold | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `agent-skill-malware` | HIGH | 124 | 5 | 0 | 218 | 0.9612 | 1.0000 | 0.9802 | 0.0224 |
| `agent-skill-malware` | LOW | 124 | 6 | 0 | 217 | 0.9538 | 1.0000 | 0.9764 | 0.0269 |
| `atr-skill-benchmark` | HIGH | 32 | 1 | 0 | 465 | 0.9697 | 1.0000 | 0.9846 | 0.0021 |
| `atr-skill-benchmark` | LOW | 32 | 1 | 0 | 465 | 0.9697 | 1.0000 | 0.9846 | 0.0021 |

The installer-relationship rule closed all 28 previously observed misses in
`agent-skill-malware`. False-positive rates are now below the 3% target for both
external corpora at both tested thresholds. The remaining ATR finding concerns
an example that exports browser cookies, so it remains visible as sensitive-file
access rather than being suppressed only to improve benchmark precision. Both
external corpora were inspected while developing rules, so the numbers are
regression evidence, not a clean, blind holdout.

Every external text sample is passed directly to `Scanner.scan_text()`. The
benchmark does not write, install, import, or execute untrusted corpus content.

## Packaging

Commands:

```powershell
python -m build
python -m twine check dist\*.whl dist\*.tar.gz
```

Observed for `0.2.0`: wheel and sdist built successfully; Twine passed for both
artifacts.

Fresh-environment installation:

- installed the wheel and sdist into separate fresh Python 3.13 venvs, including
  a clean PEP 517 build for the sdist;
- both installed console commands reported `0.2.0` and verified all 49 locked
  rules with digest
  `sha256:530eb888b295f7843b5d409a89c9149415fb1ac480599156b80c84212e66752d`;
- both installations returned `PASS` for `examples/benign-skill` and returned
  `PASS`, `complete=true`, with 2/2 behavior tests for `examples/hello-skill --allow-exec`;
- the wheel contains `rules.lock.json`, both JSON schemas, and all new scanner and
  evaluator modules; Twine accepted both artifacts.

## Release status

- PyPI distribution and CLI name: `agent-skill-check`.
- PyPI JSON API returned HTTP 404 on 2026-12-03. Availability can change.
- No artifact has been uploaded to PyPI.
- Local `0.2.0` wheel and sdist are built and pass Twine metadata checks.
- No public GitHub remote or tag has been configured.
- Trusted Publishing still requires a GitHub repository, a `pypi` environment,
  and the published `.github/workflows/release.yml` workflow.

## Remaining limits

- The rules are primarily regex, Unicode normalization, shell token analysis, and
  structured MCP checks. They are not a full AST/data-flow SEMgrep replacement.
- Contextual severity can distinguish first-party installation documentation and
  explicit examples, but it is heuristic and can disagree with organizational
  source-reputation policy.
- Author-declared tests prove those examples; they do not prove hidden behavior.
- Python audit hooks cover supported interpreter events, not arbitrary native
  syscalls, and can be skipped by explicit interpreter isolation or embedding.
- Docker shares the host kernel and is not multi-tenant VM isolation.
- The gVisor code path forwards `--runtime=runsc` to the Skill, proxy, and audit
  containers, but this host has no `runsc` runtime, so gVisor execution remains
  unverified here.
- The self-hosted Linux, Windows, and macOS Docker matrix workflows have not yet
  run on hosted/self-hosted runners.
- The blind-holdout runner is implemented, but no independent sealed holdout
  dataset has been supplied yet.
- A user-provided Docker image can change the execution environment and must be
  reviewed.
- Windows cannot prove POSIX symlink handling in this session; Linux and macOS CI
  cover it.
- PyPI publication and external-star adoption have not happened in this run.
