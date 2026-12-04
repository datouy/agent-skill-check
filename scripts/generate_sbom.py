from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent_skill_check.sbom import write_sbom  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate a CycloneDX SBOM")
    parser.add_argument("--output", default="sbom.cdx.json")
    args = parser.parse_args(argv)
    write_sbom(args.output)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
