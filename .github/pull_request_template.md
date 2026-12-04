## Summary

Describe the user-visible change and affected rule, scanner, sandbox, or release path.

## Evidence

- [ ] Tests cover the behavior or include a sanitized regression fixture.
- [ ] `python -m ruff check .`, `python -m mypy`, and the unit suite pass.
- [ ] Rule changes update `agent_skill_check/rules.lock.json` and include benign negatives.
- [ ] Holdout or external benchmark data was not used to tune a purported blind result.
- [ ] No credentials, local browser profiles, private paths, or downloaded datasets are included.
- [ ] Release or workflow changes preserve artifact attestations and trusted publishing.

## Risks and limitations

List known false positives, incomplete language coverage, cross-platform gaps, or
unverified runtime paths.
