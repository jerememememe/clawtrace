"""Portable strace collector.

Runs a target command under `strace -f` and streams parsed SyscallEvents back to
the caller in real time. This is the *portable* sensor: it needs only ptrace, so
it works on a laptop, in CI, or inside a container with no special kernel build.

In production the same SyscallEvents come from an eBPF/Falco sensor (see
ebpf/clawtrace.bpf.c and rules/clawtrace_falco.yaml) for lower overhead and
tamper-resistance. The engine and rules do not change.
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
from typing import Iterator, List, Optional

from ..events import SyscallEvent, OPEN, EXEC, CONNECT

_PID = r"(?:\[pid\s+(\d+)\]\s*)?"
_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC")

_RE_OPENAT = re.compile(_PID + r'openat\([^,]+,\s*"((?:[^"\\]|\\.)*)",\s*([A-Z0-9_|]+)')
_RE_OPEN = re.compile(_PID + r'open\(\s*"((?:[^"\\]|\\.)*)",\s*([A-Z0-9_|]+)')
_RE_EXEC = re.compile(_PID + r'execve\(\s*"((?:[^"\\]|\\.)*)"')
_RE_CONN = re.compile(_PID + r'connect\(\d+,\s*\{(sa_family=AF_INET6?[^}]*)\}')
_RE_IP4 = re.compile(r'inet_addr\("([^"]+)"\)')
_RE_IP6 = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')
_RE_PORT = re.compile(r'htons\((\d+)\)')

TRACE_SYSCALLS = "execve,openat,open,connect"


def _pid(m, default: int = 0) -> int:
    g = m.group(1)
    return int(g) if g else default


def parse_line(line: str, root_pid: int = 0) -> Optional[SyscallEvent]:
    """Parse one strace line into a SyscallEvent, or None if irrelevant."""
    if "<unfinished" in line or "resumed>" in line:
        return None  # prototype: skip interleaved fragments (see README limits)

    m = _RE_OPENAT.search(line) or _RE_OPEN.search(line)
    if m:
        path, flags = m.group(2), m.group(3)
        write = any(f in flags for f in _WRITE_FLAGS)
        return SyscallEvent(OPEN, _pid(m, root_pid), raw=line, path=path, write=write)

    m = _RE_EXEC.search(line)
    if m:
        return SyscallEvent(EXEC, _pid(m, root_pid), raw=line, binary=m.group(2))

    m = _RE_CONN.search(line)
    if m:
        body = m.group(2)
        ip4 = _RE_IP4.search(body)
        ip6 = _RE_IP6.search(body)
        port = _RE_PORT.search(body)
        return SyscallEvent(
            CONNECT, _pid(m, root_pid), raw=line,
            family="AF_INET" if ip4 else "AF_INET6" if ip6 else None,
            ip=(ip4 or ip6).group(1) if (ip4 or ip6) else None,
            port=int(port.group(1)) if port else None,
        )
    return None


class StraceCollector:
    def __init__(self, command: List[str]):
        if not shutil.which("strace"):
            raise RuntimeError("strace not found on PATH (apt install strace)")
        self.command = command
        self.proc: Optional[subprocess.Popen] = None

    def stream(self) -> Iterator[SyscallEvent]:
        """Run the command, yielding events as they happen. The worker's own
        stdout/stderr pass through to the terminal; only the trace is captured."""
        r_fd, w_fd = os.pipe()
        argv = ["strace", "-f", "-qq", "-s", "512",
                "-e", f"trace={TRACE_SYSCALLS}",
                "-o", f"/dev/fd/{w_fd}", *self.command]
        self.proc = subprocess.Popen(
            argv, pass_fds=(w_fd,), start_new_session=True)
        os.close(w_fd)
        root_pid = self.proc.pid
        with os.fdopen(r_fd, "r", errors="replace") as trace:
            for line in trace:
                ev = parse_line(line, root_pid)
                if ev is not None:
                    yield ev
        self.proc.wait()

    def kill(self) -> None:
        """Kill the whole traced process group (kill-switch on HIGH+ alert)."""
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
