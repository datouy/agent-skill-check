# Competitor and opportunity evidence

Snapshot date: 2026-12-03, Asia/Shanghai. Stars and repository metadata were
queried from the GitHub REST API on that date. They will change.

The evidence can be refreshed with:

```powershell
python benchmarks\research_snapshot.py > research-snapshot.json
```

## Demand evidence

| Repository | Stars | Current focus | What it proves |
|---|---:|---|---|
| [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) | 28,619 | Pre-install skill security scanner | Security demand is already large |
| [NVIDIA-NeMo/Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | 7,629 | Programmable LLM/agent safety controls | Guardrails are a durable category |
| [NVIDIA/SkillEvaluator](https://github.com/NVIDIA/SkillEvaluator) | 4,781 | Quality, security, compatibility, overlap, live behavior, CI templates | Security + evaluation already has a strong incumbent |
| [benchflow-ai/skillsbench](https://github.com/benchflow-ai/skillsbench) | 1,946 | Skill and agent-use benchmarks | Skill evaluation has a visible audience |
| [archestra-ai/OpenAPPA](https://github.com/archestra-ai/OpenAPPA) | 1,661 | Deterministic runtime data-flow guardrails | Teams pay attention to deterministic policy |
| [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock) | 1,037 | Agent firewall and MCP egress scanning | MCP/network controls are crowded but active |
| [PrismorSec/prismor](https://github.com/PrismorSec/prismor) | 885 | Self-hosted runtime control plane | Observe/approve/block workflows have demand |
| [mauhpr/agentlint](https://github.com/mauhpr/agentlint) | 227 | Local diff and shell-command guardrails | Lightweight local feedback has adoption |

A GitHub repository-name/description search for `agent skill check` returned 49
repositories. A search for skill-security scanners surfaced newer small projects
including `skillsafe`, `aga`, and `SkillRay`; another skill-evaluation search
returned 49 repositories. The category is active, not empty.

## Correct conclusion

The claim “almost nobody combines safety scanning and evaluation” is not supported
by current evidence. NVIDIA SkillEvaluator already combines multiple evaluation
and security tiers. SkillSpector already owns the high-visibility scanning
position, and SkillRay already advertises regex, AST, entropy, data-flow, prompt,
SARIF, and offline operation.

The remaining opportunity is narrower:

1. A small, installable, deterministic gate that is not tied to one vendor's
   cloud, model, skill registry, or CI template.
2. One policy and one fail-closed verdict across static security and behavior,
   with no silent “scan incomplete but release anyway” path.
3. Zero runtime Python dependencies and a self-contained test manifest that an
   individual skill author can commit next to the skill.
4. A Docker-only canonical verification path with network and filesystem limits,
   plus explicit opt-in for execution.
5. Easy upstream use through a composite GitHub Action and pre-commit hook.

This is a credible product wedge. It is not proof that the project will become a
GitHub “爆款”. Virality depends on distribution, accuracy on real holdout data,
trusted governance of rules, integrations, and sustained maintenance.

## Product gaps still visible

- The scanner now adds Python AST, bounded cross-statement data-flow, shell token
  analysis, and structured MCP inspection. It still does not cover every language
  or native dataflow in the depth of a full program-analysis product.
- The current external regression results are 124/124 malicious samples recalled
  on `agent-skill-malware` and 32/32 on ATR at the default HIGH threshold. The
  result improved after adding installer-relationship analysis, but both corpora
  were inspected while tuning rules, so this is not a clean blind holdout.
- The current ATR false-positive count is 9 of 466 benign samples at HIGH. These
  remaining cases involve browser-cookie or credential references, explicit
  cleanup and install commands, or documentation that embeds executable examples.
- Skill behavior is only tested through author-declared commands. This establishes
  regression coverage, not universal behavioral correctness.
- Distribution currently has no public GitHub remote or PyPI release. The Action
  and install instructions require a future public repository/tag.

## Launch criteria for a serious public release

1. Publish a reproducible wheel and sdist with signed GitHub Artifact Attestations.
2. Run the full scanner and Docker suites on Linux, Windows, and macOS supported
   configurations.
3. Add independent, time-separated holdout evaluation and report false negatives.
4. Extend AST and data-flow checks to more languages and runtime semantics while
   keeping the current rules positioned as a fast first gate.
5. Ship GitHub Action and pre-commit examples that people can copy in under five
   minutes.
6. Recruit external rule reviewers and publish rule provenance/versioning.
7. Track installs, CI adoptions, false-positive reports, and blocked bad releases;
   stars alone are not product validation.
