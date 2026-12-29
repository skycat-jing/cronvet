"""Rules for cronvet: review cron entries for risky commands and loose settings."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from .parser import CronEntry, CronEnv, ParseIssue

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "invalid-schedule": "high",
    "pipe-to-shell": "high",
    "secret-in-command": "high",
    "dangerous-rm": "high",
    "chmod-world-writable": "medium",
    "tls-verification-disabled": "medium",
    "root-cron-job": "medium",
    "insecure-path": "medium",
    "http-url": "low",
    "noisy-output": "low",
    "relative-command": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

PIPE_TO_SHELL = re.compile(
    r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby)\b",
    re.IGNORECASE,
)
SECRET_ASSIGN = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret)"
    r"\s*[=:]\s*['\"]?([^\s'\";&|]+)"
)
SECRET_FLAG = re.compile(r"(?i)--(?:password|passwd|token|api-key|secret)[= ]+['\"]?([^\s'\";&|]+)")
RM_RE = re.compile(r"\brm\s+((?:-[A-Za-z]+\s+)+)(\S+)")
CHMOD_OCTAL = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?[0-7]?[0-7][2367])\b")
CHMOD_SYMBOLIC = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*[ugoa]*[ao]*\+w\b")
TLS_OFF = re.compile(
    r"(?i)(?:curl\b[^\n;|&]*\s(?:-k|--insecure)\b|wget\b[^\n;|&]*--no-check-certificate|"
    r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|GIT_SSL_NO_VERIFY\s*=\s*['\"]?true|"
    r"sslverify\s*=\s*false|--insecure-skip-tls-verify)"
)
HTTP_URL = re.compile(r"(?i)\bhttp://[^\s'\"]+")
LEADING_ASSIGN = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)+")
CD_CHAIN = re.compile(r"^cd\s+\S+\s*&&\s*")


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, object]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "source": self.source,
            "line": self.line,
            "message": self.message,
            "subject": self.subject,
        }


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.line, f.rule))


def _secret_hit(command: str) -> Optional[str]:
    for regex in (SECRET_ASSIGN, SECRET_FLAG):
        for match in regex.finditer(command):
            value = match.group(1)
            if value.startswith("$") or value.startswith("{{") or value.lower() in ("true", "false"):
                continue
            if len(value) >= 4:
                return match.group(0)[:60]
    return None


def _first_command_token(command: str) -> str:
    text = LEADING_ASSIGN.sub("", command.strip())
    text = CD_CHAIN.sub("", text).strip()
    if not text:
        return ""
    return text.split()[0]


def analyse(
    entries: List[CronEntry],
    envs: List[CronEnv],
    issues: List[ParseIssue],
    system: bool = False,
) -> List[Finding]:
    findings: List[Finding] = []

    for issue in issues:
        findings.append(Finding("invalid-schedule", RULE_SEVERITY["invalid-schedule"], issue.line, issue.message))

    mailto: Optional[str] = None
    path_value: Optional[str] = None
    for env in envs:
        if env.name == "MAILTO":
            mailto = env.value
        if env.name == "PATH":
            path_value = env.value
            parts = env.value.split(":")
            bad = []
            for part in parts:
                if part == "" or part == "." or part == "..":
                    bad.append(part or "(empty)")
                elif not part.startswith("/"):
                    bad.append(part)
                elif part in ("/tmp", "/var/tmp", "/dev/shm"):
                    bad.append(part)
            if bad:
                findings.append(
                    Finding(
                        "insecure-path",
                        RULE_SEVERITY["insecure-path"],
                        env.line,
                        "PATH includes a relative, empty or world-writable directory; cron jobs may run attacker-controlled binaries",
                        env.value[:80],
                    )
                )

    for entry in entries:
        command = entry.command
        line = entry.line

        if PIPE_TO_SHELL.search(command):
            findings.append(
                Finding(
                    "pipe-to-shell",
                    RULE_SEVERITY["pipe-to-shell"],
                    line,
                    "downloads and executes a script directly; a compromised endpoint runs arbitrary code as this user",
                    command[:100],
                )
            )

        hit = _secret_hit(command)
        if hit:
            findings.append(
                Finding(
                    "secret-in-command",
                    RULE_SEVERITY["secret-in-command"],
                    line,
                    "credential value is written in the crontab; crontabs are world-readable in some setups and leak through backups",
                    hit,
                )
            )

        for match in RM_RE.finditer(command):
            flags = match.group(1).lower()
            target = match.group(2)
            if "r" in flags and "f" in flags:
                if target in ("/", "/*", "~", "~/*") or "$" in target or "*" in target:
                    findings.append(
                        Finding(
                            "dangerous-rm",
                            RULE_SEVERITY["dangerous-rm"],
                            line,
                            "recursive forced delete of a wildcard or variable path; an empty variable expands to /",
                            match.group(0)[:80],
                        )
                    )
                    break

        if CHMOD_OCTAL.search(command) or CHMOD_SYMBOLIC.search(command):
            findings.append(
                Finding(
                    "chmod-world-writable",
                    RULE_SEVERITY["chmod-world-writable"],
                    line,
                    "makes a file or directory world-writable",
                    command[:100],
                )
            )

        if TLS_OFF.search(command):
            findings.append(
                Finding(
                    "tls-verification-disabled",
                    RULE_SEVERITY["tls-verification-disabled"],
                    line,
                    "TLS certificate verification is disabled for a download or request",
                    command[:100],
                )
            )

        if system and entry.user is not None and entry.user in ("root", "0"):
            findings.append(
                Finding(
                    "root-cron-job",
                    RULE_SEVERITY["root-cron-job"],
                    line,
                    "job runs as root; prefer a dedicated service user",
                    f"user={entry.user}",
                )
            )

        url = HTTP_URL.search(command)
        if url:
            findings.append(
                Finding(
                    "http-url",
                    RULE_SEVERITY["http-url"],
                    line,
                    "plain HTTP URL in command; data and responses can be altered in transit",
                    url.group(0)[:80],
                )
            )

        if mailto != "" and ">" not in command and "|" not in command:
            findings.append(
                Finding(
                    "noisy-output",
                    RULE_SEVERITY["noisy-output"],
                    line,
                    "command output is not redirected; cron mails every run to MAILTO",
                    command[:100],
                )
            )

        token = _first_command_token(command)
        if token and not token.startswith("/") and not token.startswith("$") and token not in ("true", "false", ":", "["):
            findings.append(
                Finding(
                    "relative-command",
                    RULE_SEVERITY["relative-command"],
                    line,
                    "command is not an absolute path; cron runs with a minimal PATH",
                    token[:60],
                )
            )

    return findings
