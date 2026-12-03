"""Rule-lab settings."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from yara_lab.errors import ConfigError

DEFAULTS: dict[str, Any] = {
    "max_file_bytes": 32 * 1024 * 1024,
    "yara": {"max_steps": 5_000_000, "max_jump": 16},
}


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    config = copy.deepcopy(DEFAULTS)
    if path is None:
        return config
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ConfigError("config root must be an object")
    unknown = set(raw) - set(config)
    if unknown:
        raise ConfigError("unknown config keys: " + ", ".join(sorted(unknown)))
    for key, value in raw.items():
        if isinstance(config[key], dict):
            extra = set(value) - set(config[key])
            if extra:
                raise ConfigError("unknown config keys: " + ", ".join(sorted(extra)))
            config[key].update(value)
        else:
            config[key] = value
    return config
