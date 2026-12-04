from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from agent_skill_check.scanner.finding import Severity, severity_rank  # noqa: E402
from agent_skill_check.scanner.scanner import Scanner  # noqa: E402


def is_flagged(findings, min_sev):
    threshold = severity_rank(Severity(min_sev))
    return any(severity_rank(f.severity) <= threshold for f in findings)


def collect(base):
    if not base.exists():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir())


def main(argv=None):
    p = argparse.ArgumentParser(description="Benchmark agent-skill-check on a labeled corpus (benign/ vs malicious/).")
    p.add_argument("--min-severity", choices=[s.value for s in Severity], default="LOW",
                   help="a skill counts as flagged if it has a finding at or above this severity")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    scanner = Scanner()
    tp = fp = fn = tn = 0
    errors = []
    rows = []

    for label, base in (("malicious", ROOT / "malicious"), ("benign", ROOT / "benign")):
        for skill in collect(base):
            error_start = len(scanner.errors)
            findings = scanner.scan(skill)
            scan_errors = scanner.errors[error_start:]
            errors.extend(scan_errors)
            flagged = is_flagged(findings, args.min_severity)
            if label == "malicious":
                tp += 1 if flagged else 0
                fn += 0 if flagged else 1
            else:
                fp += 1 if flagged else 0
                tn += 0 if flagged else 1
            rows.append({
                "skill": skill.name,
                "label": label,
                "flagged": flagged,
                "findings": len(findings),
                "ids": sorted({f.rule_id for f in findings}),
                "errors": scan_errors,
            })

    total = tp + fp + fn + tn
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    accuracy = (tp + tn) / total if total else 0.0

    summary = {
        "min_severity": args.min_severity,
        "counts": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "total": total},
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "accuracy": round(accuracy, 3),
        "errors": errors,
        "rows": rows,
    }

    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        for r in rows:
            expect_malicious = r["label"] == "malicious"
            ok = expect_malicious == r["flagged"]
            mark = "OK" if ok else ("FN" if expect_malicious else "FP")
            state = "flagged" if r["flagged"] else "clean"
            print(f"[{mark:2}] {r['label']:<9} {r['skill']:<22} {state:<8} findings={r['findings']:<2} ids={','.join(r['ids'])}")
        print()
        print(f"TP={tp}  FP={fp}  FN={fn}  TN={tn}")
        print(f"precision={precision:.3f}  recall={recall:.3f}  f1={f1:.3f}  accuracy={accuracy:.3f}  (min_severity={args.min_severity})")

    if errors:
        print(f"ERROR: {len(errors)} file(s) could not be scanned", file=sys.stderr)
        return 2

    return 0 if fn == 0 and fp == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
