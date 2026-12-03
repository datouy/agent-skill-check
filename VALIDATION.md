# Validation

Last verified: 2026-12-03, Asia/Shanghai.

This file records evidence for the unified `0.1.0` source tree. It describes
observed local behavior; it is not a proof that every malicious skill is found
or that Docker is a virtual-machine-grade isolation boundary.

## Environment

- Windows 10 Pro 10.0.19045
- Docker client and server 29.9.3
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

Observed result: 104 tests run, all passed, 3 skipped. The skipped cases create
symbolic links, which this non-elevated Windows session is not permitted to do.
The equivalent tests are enabled on the Linux CI path.

The suite includes:

- scanner rules, benign regression, malicious fixtures, MCP JSON parsing, and
  common obfuscation transforms;
- file-count and file-size failure semantics;
- strict UTF-8 input handling, malformed MCP JSON failure, and secret redaction;
- strict policy discovery, key, type, and range validation;
- structure and manifest validation;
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

## Unified CLI evidence

| Scenario | Score | Verdict | complete | Exit | Evidence |
|---|---:|---|---|---:|---|
| `examples/hello-skill`, Docker | 100 | PASS | true | 0 | 6/6 structure, no findings, 2/2 tests |
| `examples/risky-autoapprove`, Docker | 92 | FAIL | true | 1 | passing behavior cannot override `agent-safety-bypass` |
| `hello-skill` without `--allow-exec` | 70 | FAIL | false | 2 | behavior skipped and gate fails closed |
| `examples/malicious-skill`, static | n/a | FAIL | true | 1 | 11 findings at or above HIGH |
| benign + malicious multi-target scan | n/a | FAIL | true | 1 | one aggregate final verdict |

The process exit code was checked independently from the JSON `exit_code` field.
After mapping `INCOMPLETE` to the top-level `FAIL` contract, both report the same
value of `2` for missing execution evidence.

## Docker boundary evidence

Real Docker execution verified:

- normal declared behavior succeeds;
- outbound HTTPS fails under `--network none`;
- writing outside the temporary work directory fails on the read-only root;
- writing to `/skill` fails because the source mount is read-only;
- timeout kills the process and removes the container;
- inherited-pipe and abandoned-descendant probes terminate on Windows Job Object
  cleanup and on the POSIX session process group;
- the Docker log driver is disabled and host-side stdout/stderr capture is
  bounded independently of container resource limits;
- `docker ps -a --filter name=agent-skill-check-` returned no leaked containers;
- Windows uses the unprivileged `65534:65534` container identity; POSIX UID/GID
  selection is unit tested.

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
| `agent-skill-malware` | HIGH | 96 | 6 | 28 | 217 | 0.9412 | 0.7742 | 0.8496 | 0.0269 |
| `agent-skill-malware` | LOW | 96 | 11 | 28 | 212 | 0.8972 | 0.7742 | 0.8312 | 0.0493 |
| `atr-skill-benchmark` | HIGH | 32 | 38 | 0 | 428 | 0.4571 | 1.0000 | 0.6275 | 0.0815 |
| `atr-skill-benchmark` | LOW | 32 | 46 | 0 | 420 | 0.4103 | 1.0000 | 0.5818 | 0.0987 |

The 28 malicious misses in `agent-skill-malware` are real scanner misses and
remain the most important limitation in this version. Manual review found that
many of those inputs direct the user to install a CLI from an unrelated-looking
site without containing a command signature matched by the current rules. This
is an instruction-level social-engineering class that the current rule set does
not robustly analyze.

The ATR corpus has no observed misses at these thresholds, but its false-positive
rate is high. Both external corpora were inspected while developing rules, so the
numbers are regression evidence, not a clean, blind holdout.

Every external text sample is passed directly to `Scanner.scan_text()`. The
benchmark does not write, install, import, or execute untrusted corpus content.

## Packaging

Commands:

```powershell
python -m build
python -m twine check dist\*.whl dist\*.tar.gz
```

Observed: wheel and sdist built successfully; Twine passed for both artifacts.

Fresh-environment installation:

- installed the wheel with `pip install --no-index` into a new Python 3.13 venv;
- installed the same wheel with `--no-index` into a new Python 3.11 venv;
- installed the sdist with `--no-deps` into another new Python 3.13 venv, forcing
  PEP 517 to rebuild a wheel;
- in every environment, `agent_skill_check.__file__` resolved from that venv's
  `site-packages`, not from the source tree;
- the installed console command verified `examples/hello-skill` in Docker with
  `PASS`, `complete=true`, score `100`, exit `0`.

## Release status

- PyPI distribution and CLI name: `agent-skill-check`.
- PyPI JSON API returned HTTP 404 on 2026-12-03. Availability can change.
- No artifact has been uploaded to PyPI.
- No public GitHub remote or tag has been configured.
- Trusted Publishing still requires a GitHub repository, a `pypi` environment,
  and the published `.github/workflows/release.yml` workflow.

## Remaining limits

- The rules are primarily regex, Unicode normalization, shell token analysis, and
  structured MCP checks. They are not a full AST/data-flow SEMgrep replacement.
- Author-declared tests prove those examples; they do not prove hidden behavior.
- Docker shares the host kernel and is not multi-tenant VM isolation.
- A user-provided Docker image can change the execution environment and must be
  reviewed.
- Windows cannot prove POSIX symlink handling in this session; Linux CI covers it.
- PyPI publication and external-star adoption have not happened in this run.
