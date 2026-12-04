# Architecture

## Product contract

The public surface is one CLI, one repository, one policy file, and one top-level
verdict. `scan` and `test` are diagnostic commands. `verify` is the canonical
release gate.

```mermaid
flowchart LR
    Target[Untrusted skill directory] --> Policy[agent-skill-check.toml]
    Policy --> Verify[agent-skill-check verify]
    Verify --> Structure[Structure checks]
    Verify --> Scanner[Static scanner engine]
    Verify --> Evaluator[Behavior evaluator engine]
    Scanner --> Findings[Findings, fingerprints, and completeness]
    Evaluator --> Docker[Pinned Docker sandbox]
    Evaluator --> Trace[Agent and MCP trace replay]
    Evaluator --> Audit[Capability audit]
    Docker --> Results[Test results]
    Audit --> Results
    Structure --> Decision[One verdict: PASS or FAIL]
    Findings --> Decision
    Results --> Decision
    Decision --> Exit0[0: complete PASS]
    Decision --> Exit1[1: complete FAIL]
    Decision --> Exit2[2: incomplete FAIL]
```

## Internal boundaries

### Scanner engine

`agent_skill_check.scanner` owns:

- bounded text discovery and file limits;
- the single JSON rule set;
- normalization and obfuscation handling;
- Python AST parsing and bounded cross-statement taint propagation;
- bounded JavaScript/TypeScript, PowerShell, and Shell structural data-flow analysis;
- instruction relationship analysis across distant setup text;
- structured MCP manifest parsing;
- shell chain analysis;
- context-sensitive severity for documented examples and first-party installers;
- file-level coverage for discovered, scanned, inert-asset, unsupported,
  oversized, and finding-truncated inputs;
- fail-closed errors for unreadable, oversized, unsupported, or unbounded input.
- an optional HMAC-authenticated cache keyed by content, filename, rule set,
  ignore configuration, and tool version.

The evaluator imports this engine directly. There is no fallback copy of the
security rules.

### Evaluator engine

`agent_skill_check.evaluator` owns:

- `SKILL.md` structure checks;
- strict `skill.tests.json` validation;
- typed Agent/MCP trace replay with tool allowlists, confirmation checks, secret
  argument checks, bounded turns, and assistant-output policy checks;
- declared capability limits for network, file writes, subprocesses, and sensitive files;
- bounded disposable copies;
- Docker execution and cleanup;
- an internal-network egress sidecar with exact/subdomain host allowlisting;
- one-time DNS resolution, public-address validation, connection IP pinning, and
  TLS 1.2+ certificate/hostname verification for egress targets;
- optional gVisor execution through `--runtime=runsc` on every sandbox container;
- an internal-network audit collector that keeps event output outside the skill container;
- Python audit-hook event delivery and capability violations;
- behavior result normalization;
- component scoring.

The capability hook is intentionally described as best effort. It covers Python
audit events such as socket connections, sensitive file opens, subprocesses,
native library loads, and file writes. It is not a complete syscall sandbox, and
the Docker boundary remains the primary isolation mechanism.

Process-tree control lives in `evaluator/process.py`. Docker command construction,
source copying, sandbox lifecycle, and sidecar lifecycles live in
`evaluator/docker_sandbox.py`. `evaluator/runner.py` composes those boundaries and
normalizes behavior results so process, container, and policy concerns remain
separately testable.

### Service layer

`agent_skill_check.service` joins the components. It is the only layer allowed
to collapse component states into the final verdict. It also computes stable
finding fingerprints and applies only reviewed, unexpired policy exceptions.
Baseline processing distinguishes existing from new findings, while feedback and
history modules consume the same result object without rescanning untrusted code.

### Change selection and bootstrap

`agent_skill_check.changed` selects tracked and untracked scanable files relative
to `HEAD`. `agent_skill_check.bootstrap` creates non-overwriting policy and test
manifest skeletons and performs environment diagnostics. Neither module executes
untrusted skill code.

### Trust and governance boundaries

Only a policy above the nearest Skill directory, or an explicit external policy,
is authoritative by default. A policy inside a Skill is rejected unless trusted
local development opts in. The resolved result records both the policy source
and its trust classification.

`agent_skill_check.rule_governance` computes canonical rule digests. The bundled
`rules.lock.json` is packaged with the runtime and checked in CI. Rule, parser,
holdout, and workflow changes are covered by CODEOWNERS. Blind holdouts live
outside the public repository and are accepted only with a sealed hash and
aggregate metric gates.

Component state can be `PASS`, `FAIL`, or `INCOMPLETE`. The top-level contract is:

```text
complete=true  + all gates pass  -> verdict=PASS, exit=0
complete=true  + any gate fails  -> verdict=FAIL, exit=1
complete=false + any failure     -> verdict=FAIL, exit=2
```

`INCOMPLETE` is never a top-level verdict.

## Decisions

- Runtime uses only the Python standard library.
- Python 3.11+ is required because policy parsing uses `tomllib`.
- Unknown policy fields fail closed, making typos visible.
- A semantic SHA-256 policy hash is included for reproducible audits, and a
  separate rule digest protects the built-in rule set.
- Finding fingerprints remain stable when unrelated lines move.
- Exceptions require an owner, reason, expiry, and path or fingerprint scope.
- Expired, unused, and unknown-rule exceptions are visible in the result.
- Text, JSON, SARIF, and JUnit are produced from the same normalized result object.
- Execution is opt-in with `--allow-exec`.
- The canonical `verify` command requires Docker or gVisor; gVisor is available
  when the host has registered `runsc`.
- Declared network access requires Docker, a non-empty
  `sandbox.network_allowlist`, and the egress sidecar. An empty allowlist makes
  behavior evidence incomplete.
- The Docker image is digest pinned by default, and users can override it in the
  shared policy.
- Untrusted data is never written, imported, or executed during external static
  benchmark evaluation.
- Blind holdout files are loaded only from outside the public checkout and must
  match a precommitted SHA-256 manifest.

## Scoring

The score is diagnostic, not sovereign:

- structure: 30 points;
- safety: 40 points minus 8 per finding, minimum 0;
- behavior: 30 points proportional to non-skipped passing tests.

A score at or above the threshold cannot override a blocking finding, a failed
required structure check, a failed behavior test, or incomplete evidence.
