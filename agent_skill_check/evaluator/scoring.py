from __future__ import annotations


def compute_score(structure, safety_findings, test_results):
    if structure:
        struct_ok = sum(1 for _, ok in structure)
        structure_score = 30.0 * struct_ok / len(structure)
    else:
        structure_score = 0.0

    safety_score = max(0.0, 40.0 - len(safety_findings) * 8)

    runnable = [t for t in test_results if not t.get("skipped")]
    if runnable:
        passed = sum(1 for t in runnable if t.get("passed"))
        tests_score = 30.0 * passed / len(runnable)
    else:
        tests_score = 0.0

    total = round(structure_score + safety_score + tests_score, 1)
    return {
        "structure": round(structure_score, 1),
        "safety": round(safety_score, 1),
        "tests": round(tests_score, 1),
        "total": total,
    }
