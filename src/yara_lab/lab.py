"""Copy a sample into a case directory, scan it, and seal the report.

The sample is never executed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from yara_lab.engine import compile_rules, scan
from yara_lab.errors import ParseError, SafetyError
from yara_lab.hashing import hash_bytes
from yara_lab.pe import parse_pe


def run_lab(sample: str | Path, rules_path: str | Path, out_dir: str | Path, config: dict[str, Any]) -> dict[str, Any]:
    rules = compile_rules(Path(rules_path).read_text(encoding="utf-8"), max_jump=config["yara"]["max_jump"])
    source = Path(sample)
    if source.is_symlink():
        raise SafetyError("refusing to follow a symlinked sample")
    if not source.is_file():
        raise SafetyError("sample is not a regular file")
    data = source.read_bytes()
    if not data:
        raise SafetyError("refusing to store an empty sample")
    if len(data) > config["max_file_bytes"]:
        raise SafetyError("sample exceeds max_file_bytes")
    root = Path(out_dir)
    if root.exists() and not root.is_dir():
        raise SafetyError("output path is not a directory")
    info = parse_pe(data)
    import_names: list[str] = []
    imports: list[dict[str, object]] = []
    if info is not None:
        for imported in info.imports:
            import_names.extend(imported.functions)
            imports.append({"dll": imported.dll, "functions": imported.functions})
    matches = scan(rules, data, import_names=import_names, max_steps=config["yara"]["max_steps"])
    root.mkdir(parents=True, exist_ok=True)
    inbox = root / "inbox"
    inbox.mkdir(exist_ok=True)
    stored = inbox / "sample.bin"
    if not stored.resolve().is_relative_to(root.resolve()):
        raise SafetyError("sample path escaped the case directory")
    stored.write_bytes(data)
    report = {
        "schema_version": 1,
        "tool": "yara-lab",
        "hashes": hash_bytes(data),
        "imports": imports,
        "yara": {
            "rule_count": len(rules),
            "matches": [{"rule": item.rule, "meta": item.meta, "strings": item.strings} for item in matches],
        },
        "containment": {"executed_sample": False, "network": False, "sample_path": "inbox/sample.bin"},
        "alert_count": len(matches),
    }
    encoded = json.dumps(report, indent=2, sort_keys=True).encode("utf-8")
    report_path = root / "report.json"
    report_path.write_bytes(encoded)
    seal = {
        "schema_version": 1,
        "sample_sha256": report["hashes"]["sha256"],
        "report_sha256": hashlib.sha256(encoded).hexdigest(),
        "executed_sample": False,
    }
    (root / "seal.json").write_text(json.dumps(seal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if hashlib.sha256(report_path.read_bytes()).hexdigest() != seal["report_sha256"]:
        raise ParseError("seal does not match the written report")
    return report
