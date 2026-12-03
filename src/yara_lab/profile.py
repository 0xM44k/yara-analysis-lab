"""Time each rule on one buffer."""

from __future__ import annotations

import time

from yara_lab.engine import Rule, scan


def profile_rules(rules: list[Rule], data: bytes, *, import_names: list[str] | None = None, max_steps: int = 5_000_000) -> list[dict[str, object]]:
    timings = []
    for rule in rules:
        started = time.perf_counter()
        hits = scan([rule], data, import_names=import_names, max_steps=max_steps)
        timings.append(
            {
                "rule": rule.name,
                "seconds": round(time.perf_counter() - started, 6),
                "matched": bool(hits),
            }
        )
    return timings
