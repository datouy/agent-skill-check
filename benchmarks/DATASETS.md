# External benchmark datasets

The built-in `malicious/` directory is a regression suite maintained with this
scanner. It is not evidence of real-world recall. Use the pinned external sets
for independent evaluation:

All bundled files under `benign/` and `malicious/` are original project-authored
fixtures and are covered by this repository's MIT license. Third-party skill text
is not vendored in either directory. External corpora remain excluded from Git
and are downloaded only into `benchmarks/external/` using the pinned sources and
checksums below.

```powershell
python benchmarks/fetch_external.py agent-skill-malware
python benchmarks/run_external_benchmark.py benchmarks/external/agent_skill_malware-2026-08-30/data/skills.jsonl --text-field content

python benchmarks/fetch_external.py atr-skill-benchmark
python benchmarks/run_external_benchmark.py benchmarks/external/atr_skill_benchmark-2026-08-30/data/atr-skill-benchmark.jsonl --text-field text
```

Directory corpora use this layout and scan each sample's real file set, including
extensionless scripts and unsupported binaries:

```text
corpus/
├── malicious/
│   └── sample-a/
│       └── SKILL.md
└── benign/
    └── sample-b/
        └── SKILL.md
```

```powershell
python benchmarks/run_external_benchmark.py path/to/corpus --min-severity HIGH
```

Samples with read, decode, malformed-Python, or unsupported-file errors are
reported as `inconclusive` and are not counted as true or false negatives.

## Provenance

| ID | Samples | Purpose | License | Pinned SHA-256 |
|---|---:|---|---|---|
| `agent-skill-malware` | 124 malicious / 223 benign | Real ClawHub campaign text | MIT | `d66676ce9afce9d14f9c9c715c238f66b78458cf77bc23e4f1eb75a701c61fd3` |
| `atr-skill-benchmark` | 32 malicious / 466 benign | Precision-oriented hard negatives and diverse attack families | MIT | `2971c42c9d0f9d30b788cf6f9de679f8c27b4e8ff322fc67cd42de47d16b7d81` |

The releases are mirrored by
[`daffnjk/agent-skill-security-datasets`](https://github.com/daffnjk/agent-skill-security-datasets)
from these upstream datasets:

- [yoonholee/agent-skill-malware](https://huggingface.co/datasets/yoonholee/agent-skill-malware), revision `5cff435ddab2cc34261875885de9ac50d40393ec`
- [Agent-Threat-Rule/atr-skill-benchmark](https://huggingface.co/datasets/Agent-Threat-Rule/atr-skill-benchmark), revision `7219b10d2ac077e3db8c87d43d653a67935cdb5d`

## Safety boundary

These files can contain prompt injection, shell commands, credential theft
instructions, and malware-dropper text. Keep them under `benchmarks/external/`,
which is excluded from Git. The benchmark passes each text value directly to
`Scanner.scan_text()` in memory and never writes, imports, installs, or runs the
content.

## Reporting rule

Report each dataset separately, with its fixed revision and observed metrics.
Do not pool unrelated labels into one headline score. `suspicious` or
`vulnerable` labels are not equivalent to confirmed malicious intent.
