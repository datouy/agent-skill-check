from __future__ import annotations

import argparse
import json
import urllib.error
import urllib.request

REPOSITORIES = (
    "mauhpr/agentlint",
    "archestra-ai/OpenAPPA",
    "pipelab-org/pipelock",
    "PrismorSec/prismor",
    "NVIDIA/SkillSpector",
    "NVIDIA-NeMo/Guardrails",
    "benchflow-ai/skillsbench",
    "NVIDIA/SkillEvaluator",
    "google/agents-cli",
    "evalstate/fast-agent",
)

PYPI_NAMES = (
    "agent-skill-check",
    "agent-skill-guard",
    "skill-bench",
    "skillcheck",
    "skillgate",
)


def _get_json(url):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "agent-skill-check-research/0.1",
        },
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def github_snapshot():
    result = {}
    for repository in REPOSITORIES:
        try:
            data = _get_json(f"https://api.github.com/repos/{repository}")
            result[repository] = {
                "url": data["html_url"],
                "stars": data["stargazers_count"],
                "forks": data["forks_count"],
                "language": data.get("language"),
                "license": (data.get("license") or {}).get("spdx_id"),
                "archived": data["archived"],
                "pushed_at": data["pushed_at"],
                "description": data.get("description"),
            }
        except (OSError, ValueError, KeyError) as exc:
            result[repository] = {"error": str(exc)}
    return result


def pypi_snapshot():
    result = {}
    for name in PYPI_NAMES:
        url = f"https://pypi.org/pypi/{name}/json"
        try:
            data = _get_json(url)
            result[name] = {
                "status": 200,
                "available": False,
                "version": data["info"]["version"],
            }
        except urllib.error.HTTPError as exc:
            result[name] = {
                "status": exc.code,
                "available": exc.code == 404,
            }
        except (OSError, ValueError, KeyError) as exc:
            result[name] = {"error": str(exc)}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Snapshot public competitor and PyPI-name evidence."
    )
    parser.add_argument("--github-only", action="store_true")
    parser.add_argument("--pypi-only", action="store_true")
    args = parser.parse_args(argv)

    if args.github_only and args.pypi_only:
        parser.error("--github-only and --pypi-only are mutually exclusive")
    result = {}
    if not args.pypi_only:
        result["github"] = github_snapshot()
    if not args.github_only:
        result["pypi"] = pypi_snapshot()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
