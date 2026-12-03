"""Scan files and record which rules stay quiet.

MzHeader is expected to match a normal Windows executable. The import-combination
rule and the lab marker should stay quiet on those files.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from yara_lab.engine import compile_rules, scan
from yara_lab.pe import parse_pe


def scan_files(paths: list[str | Path], rules_path: str | Path, config: dict[str, Any]) -> dict[str, object]:
    rules = compile_rules(Path(rules_path).read_text(encoding="utf-8"), max_jump=config["yara"]["max_jump"])
    rule_names = [rule.name for rule in rules]
    format_rules = [rule.name for rule in rules if str(rule.meta.get("role", "")) == "format"]
    rows = []
    for path in paths:
        source = Path(path)
        data = source.read_bytes()
        info = parse_pe(data)
        import_names: list[str] = []
        if info is not None:
            for imported in info.imports:
                import_names.extend(imported.functions)
        matches = scan(rules, data, import_names=import_names, max_steps=config["yara"]["max_steps"])
        hit = [item.rule for item in matches]
        rows.append({"path": source.name, "rules": hit, "quiet": [name for name in rule_names if name not in hit]})
    return {
        "schema_version": 1,
        "rule_names": rule_names,
        "format_rules": format_rules,
        "files": rows,
        "always_quiet": [name for name in rule_names if all(name in row["quiet"] for row in rows)],
    }
