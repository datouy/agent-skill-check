from __future__ import annotations

import json
import os
import re
import sys
import uuid
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

from .version import __version__

_REQUIREMENT_NAME_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^]]+\])?"
)


def _canonical_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{_canonical_name(name)}@{version}"


def _requirement_name(value: str) -> str | None:
    match = _REQUIREMENT_NAME_RE.match(value.split(";", 1)[0])
    return _canonical_name(match.group(1)) if match else None


def _metadata_value(metadata_value: Any, key: str) -> str | None:
    try:
        values = metadata_value.get_all(key)
    except (AttributeError, KeyError, TypeError):
        return None
    return str(values[0]) if values else None


def build_sbom() -> dict:
    distributions = sorted(
        metadata.distributions(),
        key=lambda item: (
            _canonical_name(_metadata_value(item.metadata, "Name") or "unknown"),
            item.version,
        ),
    )
    components = []
    refs: dict[str, str] = {}
    requires: dict[str, tuple[str, ...]] = {}
    for dist in distributions:
        name = _metadata_value(dist.metadata, "Name") or "unknown"
        if _canonical_name(name) == "agent-skill-check":
            continue
        version = dist.version
        purl = _purl(name, version)
        refs[_canonical_name(name)] = purl
        entries = dist.requires or ()
        requires[_canonical_name(name)] = tuple(
            requirement
            for value in entries
            if (requirement := _requirement_name(value)) is not None
        )
        component: dict[str, object] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
            "scope": "required",
        }
        license_expression = _metadata_value(dist.metadata, "License-Expression")
        legacy_license = _metadata_value(dist.metadata, "License")
        license_text = license_expression or legacy_license
        if license_text and len(license_text) <= 200:
            component["licenses"] = [{"license": {"name": license_text}}]
        components.append(component)

    root_ref = _purl("agent-skill-check", __version__)
    try:
        root_requires = metadata.requires("agent-skill-check") or ()
    except metadata.PackageNotFoundError:
        root_requires = ()
    root_dependency_set = set()
    for value in root_requires:
        requirement = _requirement_name(value)
        if requirement in refs:
            root_dependency_set.add(refs[requirement])
    root_dependencies = sorted(root_dependency_set)
    dependencies = [{"ref": root_ref, "dependsOn": root_dependencies}]
    for name, purl in sorted(refs.items()):
        dependencies.append({
            "ref": purl,
            "dependsOn": sorted({refs[item] for item in requires.get(name, ()) if item in refs}),
        })

    seed = json.dumps(
        {
            "root": root_ref,
            "components": [(item["bom-ref"], item["version"]) for item in components],
            "python": sys.version.split()[0],
        },
        sort_keys=True,
    )
    serial = uuid.uuid5(uuid.NAMESPACE_URL, seed)
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        timestamp = datetime.fromtimestamp(int(epoch), tz=UTC)
    else:
        timestamp = datetime.now(UTC)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp.isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "agent-skill-check",
                    "version": __version__,
                }],
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "agent-skill-check",
                "version": __version__,
                "purl": root_ref,
            },
        },
        "components": components,
        "dependencies": dependencies,
        "properties": [{
            "name": "agent_skill_check:python",
            "value": sys.version.split()[0],
        }],
    }


def write_sbom(path: str | Path) -> None:
    output = Path(path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(build_sbom(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
