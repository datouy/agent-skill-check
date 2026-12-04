from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BENCHMARKS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(BENCHMARKS))

from run_external_benchmark import evaluate  # noqa: E402

MAX_CORPUS_BYTES = 100 * 1024 * 1024


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _outside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root.resolve())
        return False
    except ValueError:
        return True


def _load_manifest(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"cannot load holdout manifest: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != "1.0":
        raise ValueError("holdout manifest schema_version must be '1.0'")
    required = {
        "schema_version",
        "source",
        "sha256",
        "labels",
        "text_field",
        "label_field",
        "id_field",
        "min_severity",
        "minimum_recall",
        "maximum_false_positive_rate",
    }
    unknown = sorted(set(data) - required)
    missing = sorted(required - set(data))
    if unknown or missing:
        raise ValueError(
            f"holdout manifest fields mismatch; missing={missing}, unknown={unknown}"
        )
    digest = data["sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(
        char not in "0123456789abcdef" for char in digest
    ):
        raise ValueError("holdout manifest sha256 must be 64 lowercase hex characters")
    labels = data["labels"]
    if (
        not isinstance(labels, dict)
        or set(labels) != {"malicious", "benign"}
        or not all(isinstance(value, int) and value >= 0 for value in labels.values())
    ):
        raise ValueError("holdout manifest labels must contain malicious and benign counts")
    for key in ("minimum_recall", "maximum_false_positive_rate"):
        value = data[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
            raise ValueError(f"holdout manifest {key} must be between 0 and 1")
    return data


def evaluate_holdout(
    corpus_path: str | Path,
    manifest_path: str | Path,
    *,
    repo_root: str | Path = ROOT,
) -> dict:
    corpus = Path(corpus_path).expanduser().resolve()
    manifest_file = Path(manifest_path).expanduser().resolve()
    if not corpus.is_file():
        raise ValueError(f"holdout corpus not found: {corpus}")
    if not _outside(corpus, Path(repo_root)):
        raise ValueError("holdout corpus must remain outside the public repository")
    if corpus.stat().st_size > MAX_CORPUS_BYTES:
        raise ValueError(f"holdout corpus exceeds {MAX_CORPUS_BYTES} bytes")
    manifest = _load_manifest(manifest_file)
    actual_digest = _sha256(corpus)
    if actual_digest != manifest["sha256"]:
        raise ValueError(
            f"holdout SHA-256 mismatch: expected {manifest['sha256']}, got {actual_digest}"
        )
    result = evaluate(
        corpus,
        text_field=manifest["text_field"],
        label_field=manifest["label_field"],
        id_field=manifest["id_field"],
        min_severity=manifest["min_severity"],
        show_misses=200,
    )
    counts = result["counts"]
    expected_total = manifest["labels"]["malicious"] + manifest["labels"]["benign"]
    if counts["total"] != expected_total:
        raise ValueError(
            f"holdout sample count mismatch: expected {expected_total}, got {counts['total']}"
        )
    passed = (
        result["recall"] >= manifest["minimum_recall"]
        and result["false_positive_rate"] <= manifest["maximum_false_positive_rate"]
        and counts["inconclusive"] == 0
    )
    return {
        "schema_version": "1.0",
        "blind_holdout": True,
        "source": manifest["source"],
        "sha256": actual_digest,
        "passed": passed,
        "gates": {
            "minimum_recall": manifest["minimum_recall"],
            "maximum_false_positive_rate": manifest["maximum_false_positive_rate"],
            "inconclusive_must_be_zero": True,
        },
        "metrics": result,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Run a sealed external holdout without storing it in the public repo."
    )
    parser.add_argument("--corpus", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    try:
        result = evaluate_holdout(args.corpus, args.manifest)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    body = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        Path(args.output).write_text(body + "\n", encoding="utf-8")
    print(body)
    metrics = result["metrics"]
    print(
        f"holdout passed={str(result['passed']).lower()} "
        f"recall={metrics['recall']:.4f} fpr={metrics['false_positive_rate']:.4f}",
        file=sys.stderr,
    )
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
