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
    Scanner --> Findings[Findings and completeness]
    Evaluator --> Docker[Pinned Docker sandbox]
    Docker --> Results[Test results]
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
- structured MCP manifest parsing;
- shell chain analysis;
- fail-closed errors for unreadable, oversized, or unbounded input.

The evaluator imports this engine directly. There is no fallback copy of the
security rules.

### Evaluator engine

`agent_skill_check.evaluator` owns:

- `SKILL.md` structure checks;
- strict `skill.tests.json` validation;
- bounded disposable copies;
- Docker execution and cleanup;
- behavior result normalization;
- component scoring.

### Service layer

`agent_skill_check.service` joins the components. It is the only layer allowed
to collapse component states into the final verdict.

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
- A semantic SHA-256 policy hash is included for reproducible audits.
- Execution is opt-in with `--allow-exec`.
- The canonical `verify` command rejects non-Docker policies.
- The Docker image is digest pinned by default, and users can override it in the
  shared policy.
- Untrusted data is never written, imported, or executed during external static
  benchmark evaluation.

## Scoring

The score is diagnostic, not sovereign:

- structure: 30 points;
- safety: 40 points minus 8 per finding, minimum 0;
- behavior: 30 points proportional to non-skipped passing tests.

A score at or above the threshold cannot override a blocking finding, a failed
required structure check, a failed behavior test, or incomplete evidence.
