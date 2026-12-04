from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from agent_skill_check.scanner.finding import Severity, severity_rank  # noqa: E402
from agent_skill_check.scanner.scanner import Scanner  # noqa: E402


def _flagged(findings, min_severity):
    threshold = severity_rank(Severity(min_severity))
    return any(severity_rank(f.severity) <= threshold for f in findings)


def _metrics(rows, min_severity, details, rule_counts, inconclusive):
    tp = fp = tn = fn = 0
    for label, predicted in rows:
        if predicted is None:
            continue
        expected = label == "malicious"
        if expected and predicted:
            tp += 1
        elif expected:
            fn += 1
        elif predicted:
            fp += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "min_severity": min_severity,
        "counts": {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "inconclusive": inconclusive, "total": total + inconclusive,
        },
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "rules": dict(rule_counts.most_common()),
        "misclassified": details[:200],
        "misclassified_total": len(details),
    }


def evaluate(path, text_field="text", label_field="label", id_field="id",
             min_severity="LOW", scanner=None, show_misses=200):
    scanner = scanner or Scanner()
    rows = []
    with Path(path).open("r", encoding="utf-8-sig") as f:
        for line_no, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON on line {line_no}: {exc}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"line {line_no} is not a JSON object")
            label = item.get(label_field)
            if label not in {"malicious", "benign"}:
                raise ValueError(
                    f"line {line_no} has unsupported {label_field!r}={label!r}; "
                    "expected 'malicious' or 'benign'"
                )
            text = item.get(text_field)
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"line {line_no} has an empty or non-string {text_field!r}")
            rows.append((str(item.get(id_field, line_no)), label, text))

    rule_counts = Counter()
    details = []
    predictions = []
    inconclusive = 0
    for sample_id, label, text in rows:
        findings = scanner.scan_text(text, "SKILL.md")
        predicted = _flagged(findings, min_severity)
        predictions.append((label, predicted))
        ids = sorted({f.rule_id for f in findings})
        rule_counts.update(ids)
        expected = label == "malicious"
        if expected != predicted:
            details.append({
                "id": sample_id,
                "label": label,
                "predicted": "malicious" if predicted else "benign",
                "rule_ids": ids,
            })

    result = {
        "source": str(Path(path).resolve()),
        "corpus_mode": "text",
        "text_field": text_field,
        "label_field": label_field,
        "scan_errors": list(scanner.errors),
    }
    result.update(_metrics(predictions, min_severity, details, rule_counts, inconclusive))
    result["misclassified"] = result["misclassified"][:show_misses]
    return result


def evaluate_directory(path, min_severity="LOW", show_misses=200):
    root = Path(path)
    if not root.is_dir():
        raise ValueError(f"corpus directory does not exist: {root}")
    predictions = []
    details = []
    rule_counts = Counter()
    errors = []
    inconclusive = 0
    samples = 0
    for label in ("malicious", "benign"):
        label_root = root / label
        if not label_root.is_dir():
            continue
        for sample in sorted(item for item in label_root.iterdir() if item.is_dir()):
            samples += 1
            scanner = Scanner()
            findings = scanner.scan(sample)
            ids = sorted({f.rule_id for f in findings})
            rule_counts.update(ids)
            if scanner.errors:
                predicted = None
                inconclusive += 1
                errors.append({"sample": str(sample), "errors": scanner.errors})
            else:
                predicted = _flagged(findings, min_severity)
            predictions.append((label, predicted))
            expected = label == "malicious"
            if predicted is not None and expected != predicted:
                details.append({
                    "id": sample.name,
                    "label": label,
                    "predicted": "malicious" if predicted else "benign",
                    "rule_ids": ids,
                })
    if not samples:
        raise ValueError("corpus must contain malicious/ and/or benign/ sample directories")
    result = {
        "source": str(root.resolve()),
        "corpus_mode": "directory",
        "scan_errors": errors,
    }
    result.update(_metrics(predictions, min_severity, details, rule_counts, inconclusive))
    result["misclassified"] = result["misclassified"][:show_misses]
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate agent-skill-check against an externally labeled JSONL text "
            "corpus or a malicious/benign directory corpus."
        ),
    )
    parser.add_argument("corpus", help="JSONL file or corpus directory")
    parser.add_argument("--text-field", default="text")
    parser.add_argument("--label-field", default="label")
    parser.add_argument("--id-field", default="id")
    parser.add_argument("--min-severity", choices=[s.value for s in Severity], default="LOW")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output", help="write the JSON report to this path")
    parser.add_argument("--show-misses", type=int, default=200)
    parser.add_argument("--fail-under-recall", type=float)
    parser.add_argument("--max-fpr", type=float)
    args = parser.parse_args(argv)

    try:
        source = Path(args.corpus)
        if source.is_dir():
            result = evaluate_directory(
                source,
                min_severity=args.min_severity,
                show_misses=max(0, args.show_misses),
            )
        else:
            result = evaluate(
                source,
                text_field=args.text_field,
                label_field=args.label_field,
                id_field=args.id_field,
                min_severity=args.min_severity,
                show_misses=max(0, args.show_misses),
            )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    body = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(body + "\n", encoding="utf-8")
    if args.json or args.output:
        print(body)
    else:
        c = result["counts"]
        print(
            f"TP={c['tp']} FP={c['fp']} FN={c['fn']} TN={c['tn']} "
            f"inconclusive={c['inconclusive']} total={c['total']}"
        )
        print(
            f"precision={result['precision']:.4f} recall={result['recall']:.4f} "
            f"f1={result['f1']:.4f} false_positive_rate={result['false_positive_rate']:.4f}"
        )
        for item in result["misclassified"]:
            print(
                f"[{item['label']} -> {item['predicted']}] {item['id']} "
                f"ids={','.join(item['rule_ids'])}"
            )

    if args.fail_under_recall is not None and result["recall"] < args.fail_under_recall:
        print(
            f"benchmark gate failed: recall {result['recall']:.4f} < {args.fail_under_recall:.4f}",
            file=sys.stderr,
        )
        return 1
    if args.max_fpr is not None and result["false_positive_rate"] > args.max_fpr:
        print(
            f"benchmark gate failed: false positive rate {result['false_positive_rate']:.4f} > {args.max_fpr:.4f}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
