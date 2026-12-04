# Rule governance

The built-in rule set is a release artifact. Changes to it require code review,
regression evidence, and an updated lock file.

## Required review

- `.github/CODEOWNERS` assigns rule, parser, workflow, and holdout changes to a
  repository security owner.
- A rule pull request must include at least one malicious positive and one benign
  negative. Changes that can affect precision must run the maintained regression
  suite and report each external corpus separately.
- External benchmark and blind holdout content stays outside the public
  repository. Results may be attached as aggregate metrics only.
- A holdout used for rule development is no longer a blind holdout. Record that
  transition explicitly and obtain a new sealed corpus.

## Rule lock

Generate a lock for a reviewed custom rule file:

```powershell
agent-skill-check rules lock --rules rules.json --reviewed-by reviewer-name > rules.lock.json
```

Verify the built-in set or a custom set:

```powershell
agent-skill-check rules verify
agent-skill-check rules verify --rules rules.json --lock rules.lock.json
```

CI fails when the bundled lock does not match the bundled rules. A lock records
rule identifiers, versions, status, confidence, severities, and a canonical
SHA-256 digest. It does not independently prove that a reviewer understood the
change; branch protection and CODEOWNERS provide that control.

## External reviewers

The governance process supports named external reviewers through
`--reviewed-by`, but this repository does not yet have a recruited independent
reviewer. Until one is appointed and recorded, a lock must not claim external
review. The project owner should configure a protected review team and require
it for the paths listed in CODEOWNERS.

## Versioning

- Keep a stable rule ID when semantics remain compatible.
- Use `experimental` status for newly added structural analyzers until external
  regression evidence is reviewed.
- Change the rule `version` when matching semantics or confidence materially
  change.
- Deprecate rules rather than silently reusing an identifier for a different
  detection.
