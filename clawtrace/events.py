"""Collector-agnostic syscall event model.

Every collector (strace today, eBPF/Falco in production) normalises whatever it
observes into a SyscallEvent. The detection engine only ever sees these, so the
exact same rules run regardless of how the events were captured.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

OPEN = "open"        # a file was opened (path + whether for write)
EXEC = "exec"        # a program was exec'd (binary path)
CONNECT = "connect"  # an outbound socket connect (family / ip / port)


@dataclass
class SyscallEvent:
    kind: str
    pid: int
    raw: str = ""                    # original line, kept for the alert trail

    # OPEN
    path: Optional[str] = None
    write: bool = False              # opened O_WRONLY / O_RDWR / O_CREAT

    # EXEC
    binary: Optional[str] = None

    # CONNECT
    family: Optional[str] = None     # AF_INET / AF_INET6
    ip: Optional[str] = None
    port: Optional[int] = None

    extra: dict = field(default_factory=dict)

    def short(self) -> str:
        if self.kind == OPEN:
            return f"open[{'write' if self.write else 'read'}] {self.path}"
        if self.kind == EXEC:
            return f"exec {self.binary}"
        if self.kind == CONNECT:
            return f"connect {self.ip}:{self.port} ({self.family})"
        return f"{self.kind} {self.raw}"
