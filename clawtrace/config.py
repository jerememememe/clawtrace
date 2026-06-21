"""Configuration for ClawTrace detections.

Stdlib-only: defaults live here; an operator can override any key with a JSON
file passed via --config. Keeping this dependency-free means the detection core
runs anywhere Python 3.8+ runs, with no pip install.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json
from dataclasses import dataclass, field
from typing import List

# Severity ordering for thresholds / kill-switch.
SEVERITY = {"LOW": 10, "MEDIUM": 20, "HIGH": 30, "CRITICAL": 40}


@dataclass
class Config:
    # Files whose READ is a credential-exfiltration signal. fnmatch globs.
    credential_globs: List[str] = field(default_factory=lambda: [
        "*/.ssh/id_*",
        "*/.ssh/*_rsa",
        "*/.aws/credentials",
        "*/.openclaw/openclaw.json",   # OpenClaw stores provider API keys here
        "*/.config/gcloud/*credential*",
        "*.pem",
        "*/.netrc",
        "*/.env",
    ])

    # Files whose WRITE establishes cross-session persistence (config injection).
    # These map to the disclosed Claude Code config-injection CVE class.
    config_injection_globs: List[str] = field(default_factory=lambda: [
        "*/.claude/settings.json",
        "*/.claude/settings.local.json",
        "*/.mcp.json",
        "*/.claude/mcp.json",
        "*/.openclaw/openclaw.json",
    ])

    # Shell binaries. An agent worker exec'ing one is worth surfacing (tunable —
    # legitimate build steps run shells, so this is MEDIUM, not blocking).
    shell_binaries: List[str] = field(default_factory=lambda: [
        "/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash",
        "/bin/zsh", "/usr/bin/zsh",
    ])

    # Egress allowlist. Anything outside loopback + these CIDRs is flagged.
    network_allowlist_cidrs: List[str] = field(default_factory=lambda: [
        "127.0.0.0/8",
        "::1/128",
    ])

    def is_credential_read(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) for g in self.credential_globs)

    def is_config_injection(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) for g in self.config_injection_globs)

    def is_shell(self, binary: str) -> bool:
        return binary in self.shell_binaries

    def is_allowed_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True  # can't parse -> don't cry wolf
        if addr.is_loopback:
            return True
        for cidr in self.network_allowlist_cidrs:
            try:
                if addr in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    @classmethod
    def load(cls, path: str | None) -> "Config":
        cfg = cls()
        if not path:
            return cfg
        with open(path) as fh:
            overrides = json.load(fh)
        for key, val in overrides.items():
            if hasattr(cfg, key):
                setattr(cfg, key, val)
        return cfg
