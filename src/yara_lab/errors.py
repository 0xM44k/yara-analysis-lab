"""Typed failures for the lab. Callers map these to exit code 2."""


class DefenseLabError(Exception):
    """Base error for expected operational failures."""


class ConfigError(DefenseLabError):
    """Configuration is missing, unknown, or out of range."""


class ParseError(DefenseLabError):
    """A file, rule, capture, or table could not be parsed."""


class SafetyError(DefenseLabError):
    """A requested action would break a safety invariant."""


class ContainmentError(SafetyError):
    """A path or sample handling step escaped the lab boundary."""
