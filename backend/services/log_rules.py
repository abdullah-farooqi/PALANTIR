"""Host log lines that show someone covering their tracks, raised as alerts so an investigation and a capture follow.

shortcut: this reads only what reaches the journal, which is what sudo and systemd log. A root shell or a process that
skips sudo leaves no line here; seeing those needs auditd on the host. Add rules to RULES as they prove useful.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

CHART = "logs"          # alerts from these rules sit under this chart, apart from the metric charts
QUIET_SECONDS = 3600    # an alert clears once its rule has not matched for this long, like a metric that fell back
_LOGGERS = r"(?:systemd-journald|rsyslog|syslog-ng|auditd)"


@dataclass(frozen=True)
class LogRule:
    key: str
    title: str
    technique: str      # MITRE ATT&CK id
    severity: str       # the alert level: WARNING or CRITICAL
    pattern: re.Pattern

    @property
    def alert_name(self) -> str:
        return f"Log tampering: {self.title} ({self.technique})"


RULES = (
    # Routine maintenance does this too, so it is a warning, not a critical alert.
    LogRule("journal_vacuumed", "journal vacuumed", "T1070.002", "WARNING",
            re.compile(r"COMMAND=\S*journalctl\b[^;]*--vacuum-(?:time|size|files)\b")),
    LogRule("logging_stopped", "logging service stopped", "T1562.001", "CRITICAL",
            re.compile(rf"COMMAND=\S*(?:systemctl\b[^;]*\b(?:stop|disable|mask|kill)\b[^;]*\b{_LOGGERS}(?:\.service|\.socket)?\b"
                       rf"|service\s+(?:rsyslog|syslog-ng|auditd)\s+stop\b)")),
    LogRule("logs_deleted", "log files deleted", "T1070.002", "WARNING",
            re.compile(r"COMMAND=\S*/(?:rm|shred|unlink|truncate)\b[^;]*\s/var/log\b")),
)


def matching(message: str) -> list[LogRule]:
    return [rule for rule in RULES if rule.pattern.search(message or "")]
