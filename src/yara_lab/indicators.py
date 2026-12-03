"""API-name sets used as weak static evidence.

These are names, not a description of how to combine them. A hit is a
triage clue and is capped by the scorer.
"""

from __future__ import annotations

INJECTION_APIS = frozenset(
    {
        "virtualalloc",
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntwritevirtualmemory",
        "queueuserapc",
    }
)

SUSPICIOUS_APIS = INJECTION_APIS | frozenset(
    {
        "urldownloadtofile",
        "winexec",
        "shellexecute",
        "isdebuggerpresent",
    }
)


def normalize_api(name: str) -> str:
    lowered = name.strip().lower()
    if lowered.endswith(("a", "w")):
        base = lowered[:-1]
        if base in SUSPICIOUS_APIS:
            return base
    return lowered
