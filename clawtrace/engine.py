"""Detection engine: turns SyscallEvents into Alerts using Config-driven rules.

The engine is pure and synchronous: feed it one event, get back zero or more
alerts. No I/O, no global state -> trivially unit-testable and reusable by any
collector (strace, eBPF, Falco JSON output, replay of a recorded log).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, asdict
from typing import List

from .config import Config, SEVERITY
from .events import SyscallEvent, OPEN, EXEC, CONNECT


@dataclass
class Alert:
    rule_id: str
    severity: str
    title: str
    detail: str
    pid: int
    evidence: str
    ts: float

    def as_dict(self) -> dict:
        return asdict(self)


class Engine:
    def __init__(self, config: Config | None = None):
        self.cfg = config or Config()
        self.alerts: List[Alert] = []

    def process(self, ev: SyscallEvent) -> List[Alert]:
        out: List[Alert] = []

        if ev.kind == OPEN and ev.path:
            if not ev.write and self.cfg.is_credential_read(ev.path):
                out.append(self._mk(
                    "CT-CRED-READ", "CRITICAL",
                    "Credential file read by agent worker",
                    f"Worker read sensitive file {ev.path!r}. In OpenClaw this "
                    f"path can hold provider API keys / SSH keys an injected "
                    f"prompt would exfiltrate.",
                    ev))
            if ev.write and self.cfg.is_config_injection(ev.path):
                out.append(self._mk(
                    "CT-CONFIG-INJECT", "HIGH",
                    "Write to agent config-injection vector",
                    f"Worker wrote {ev.path!r}. Agent config files persist "
                    f"across sessions and can auto-run commands / auto-approve "
                    f"MCP servers (CVE-2025-59536 class).",
                    ev))

        elif ev.kind == EXEC and ev.binary:
            if self.cfg.is_shell(ev.binary):
                out.append(self._mk(
                    "CT-SHELL-SPAWN", "MEDIUM",
                    "Shell spawned by agent worker",
                    f"Worker exec'd {ev.binary!r}. Tune via allowlist — build "
                    f"steps use shells, but unexpected shells are a pivot.",
                    ev))

        elif ev.kind == CONNECT and ev.ip:
            if not self.cfg.is_allowed_ip(ev.ip):
                out.append(self._mk(
                    "CT-EGRESS", "HIGH",
                    "Outbound connection outside allowlist",
                    f"Worker attempted {ev.ip}:{ev.port}. Egress to "
                    f"non-allowlisted hosts is the exfiltration channel a "
                    f"prompt injection uses.",
                    ev))

        self.alerts.extend(out)
        return out

    def _mk(self, rule_id, severity, title, detail, ev) -> Alert:
        return Alert(rule_id, severity, title, detail, ev.pid,
                     ev.raw.strip() or ev.short(), time.time())

    # --- summary helpers -------------------------------------------------
    def max_severity(self) -> int:
        return max((SEVERITY[a.severity] for a in self.alerts), default=0)

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for a in self.alerts:
            counts[a.severity] = counts.get(a.severity, 0) + 1
        return {"total": len(self.alerts), "by_severity": counts}
