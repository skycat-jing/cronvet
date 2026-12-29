"""Crontab parser: user crontabs (5 fields) and system crontabs (5 fields + user)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MACROS = {
    "@reboot",
    "@yearly",
    "@annually",
    "@monthly",
    "@weekly",
    "@daily",
    "@midnight",
    "@hourly",
}

MONTH_NAMES = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
DOW_NAMES = {
    "sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6,
}

# (name, low, high, names)
FIELDS = [
    ("minute", 0, 59, None),
    ("hour", 0, 23, None),
    ("day-of-month", 1, 31, None),
    ("month", 1, 12, MONTH_NAMES),
    ("day-of-week", 0, 7, DOW_NAMES),
]

ENV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


@dataclass
class CronEntry:
    line: int
    schedule: str
    command: str
    user: Optional[str] = None
    fields: List[str] = field(default_factory=list)


@dataclass
class CronEnv:
    line: int
    name: str
    value: str


@dataclass
class ParseIssue:
    line: int
    message: str


def _value(text: str, names) -> Optional[int]:
    low = text.lower()
    if names and low in names:
        return names[low]
    if text.isdigit():
        return int(text)
    return None


def validate_field(text: str, index: int) -> Optional[str]:
    """Return an error message when a single cron field is malformed."""
    name, lo, hi, names = FIELDS[index]
    if not text:
        return f"empty {name} field"
    for part in text.split(","):
        if not part:
            return f"empty list item in {name} field '{text}'"
        step_text = None
        if "/" in part:
            base, step_text = part.split("/", 1)
            if not step_text.isdigit() or int(step_text) == 0:
                return f"bad step '{step_text}' in {name} field '{text}'"
        else:
            base = part
        if base == "*":
            continue
        if "-" in base:
            left, right = base.split("-", 1)
            left_value = _value(left, names)
            right_value = _value(right, names)
            if left_value is None or right_value is None:
                return f"bad range '{base}' in {name} field '{text}'"
            if not (lo <= left_value <= hi and lo <= right_value <= hi):
                return f"range '{base}' out of bounds in {name} field '{text}'"
            if left_value > right_value:
                return f"reversed range '{base}' in {name} field '{text}'"
            continue
        single = _value(base, names)
        if single is None:
            return f"bad value '{base}' in {name} field '{text}'"
        if not (lo <= single <= hi):
            return f"value '{base}' out of bounds in {name} field '{text}'"
    return None


def parse_crontab(text: str, system: bool = False) -> Tuple[List[CronEntry], List[CronEnv], List[ParseIssue]]:
    entries: List[CronEntry] = []
    envs: List[CronEnv] = []
    issues: List[ParseIssue] = []

    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = ENV_RE.match(line)
        if match:
            value = match.group(2)
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            envs.append(CronEnv(number, match.group(1), value))
            continue

        tokens = line.split()
        if tokens[0].startswith("@"):
            macro = tokens[0].lower()
            if macro not in MACROS:
                issues.append(ParseIssue(number, f"unknown schedule macro '{tokens[0]}'"))
                continue
            rest = tokens[1:]
            if system:
                if len(rest) < 2:
                    issues.append(ParseIssue(number, "system crontab entry needs a user and a command"))
                    continue
                entries.append(CronEntry(number, macro, " ".join(rest[1:]), user=rest[0]))
            else:
                if not rest:
                    issues.append(ParseIssue(number, "entry has no command"))
                    continue
                entries.append(CronEntry(number, macro, " ".join(rest)))
            continue

        if len(tokens) < 6:
            issues.append(ParseIssue(number, "expected 5 time fields and a command"))
            continue
        fields = tokens[:5]
        rest = tokens[5:]
        if system:
            if len(rest) < 2:
                issues.append(ParseIssue(number, "system crontab entry needs a user and a command"))
                continue
            user = rest[0]
            command = " ".join(rest[1:])
        else:
            user = None
            command = " ".join(rest)

        bad = False
        for index, value in enumerate(fields):
            error = validate_field(value, index)
            if error:
                issues.append(ParseIssue(number, error))
                bad = True
                break
        if bad:
            continue
        entries.append(CronEntry(number, " ".join(fields), command, user=user, fields=fields))

    return entries, envs, issues
