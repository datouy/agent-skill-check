from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path, PurePosixPath

DATASETS = {
    "agent-skill-malware": {
        "url": (
            "https://github.com/daffnjk/agent-skill-security-datasets/releases/download/"
            "agent_skill_malware-2026-08-30/agent_skill_malware-2026-08-30.tar.gz"
        ),
        "sha256": "d66676ce9afce9d14f9c9c715c238f66b78458cf77bc23e4f1eb75a701c61fd3",
        "archive_root": "agent_skill_malware-2026-08-30",
        "jsonl": "data/skills.jsonl",
        "text_field": "content",
        "label_field": "label",
        "id_field": "id",
        "license": "MIT",
    },
    "atr-skill-benchmark": {
        "url": (
            "https://github.com/daffnjk/agent-skill-security-datasets/releases/download/"
            "atr_skill_benchmark-2026-08-30/atr_skill_benchmark-2026-08-30.tar.gz"
        ),
        "sha256": "2971c42c9d0f9d30b788cf6f9de679f8c27b4e8ff322fc67cd42de47d16b7d81",
        "archive_root": "atr_skill_benchmark-2026-08-30",
        "jsonl": "data/atr-skill-benchmark.jsonl",
        "text_field": "text",
        "label_field": "label",
        "id_field": "id",
        "license": "MIT",
    },
}


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_extract(archive, destination):
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        if len(members) > 1000:
            raise ValueError("archive contains too many members")
        total = 0
        for member in members:
            rel = PurePosixPath(member.name)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError(f"unsafe archive path: {member.name}")
            if member.issym() or member.islnk() or member.isdev() or not (
                member.isfile() or member.isdir()
            ):
                raise ValueError(f"unsupported archive member: {member.name}")
            total += member.size
            if total > 100 * 1024 * 1024:
                raise ValueError("archive expands beyond 100 MiB")
        for member in members:
            target = (destination / member.name).resolve()
            if destination not in target.parents and target != destination:
                raise ValueError(f"archive path escapes destination: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError(f"cannot read archive member: {member.name}")
            with source, target.open("wb") as output:
                shutil.copyfileobj(source, output)


def fetch(dataset, output):
    spec = DATASETS[dataset]
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    archive = output / (Path(spec["url"]).name)
    if archive.exists() and _sha256(archive) != spec["sha256"]:
        archive.unlink()
    if not archive.exists():
        request = urllib.request.Request(
            spec["url"],
            headers={"User-Agent": "agent-skill-check-benchmark/0.1"},
        )
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(delete=False, dir=output) as tmp:
                temp_path = Path(tmp.name)
                downloaded = 0
                with urllib.request.urlopen(request, timeout=60) as response:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if downloaded > 50 * 1024 * 1024:
                            raise ValueError("download exceeds 50 MiB")
                        tmp.write(chunk)
            # Windows cannot rename a file while the temporary handle is open.
            temp_path.replace(archive)
        except Exception:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()
            raise
    actual = _sha256(archive)
    if actual != spec["sha256"]:
        raise ValueError(f"SHA-256 mismatch: expected {spec['sha256']}, got {actual}")
    extracted = output / spec["archive_root"]
    if not extracted.exists():
        _safe_extract(archive, output)
    corpus = extracted / spec["jsonl"]
    if not corpus.is_file():
        raise ValueError(f"dataset JSONL is missing: {corpus}")
    return corpus


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fetch a pinned external skill-security corpus.")
    parser.add_argument("dataset", choices=sorted(DATASETS))
    parser.add_argument(
        "--output",
        default=str(Path(__file__).resolve().parent / "external"),
        help="directory for the verified archive and extracted untrusted data",
    )
    args = parser.parse_args(argv)
    try:
        corpus = fetch(args.dataset, args.output)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    spec = DATASETS[args.dataset]
    print(f"dataset: {args.dataset}")
    print(f"license: {spec['license']}")
    print(f"jsonl: {corpus}")
    print(f"sha256: {spec['sha256']}")
    print("warning: treat extracted content as hostile data; never install or execute it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
