<p align="center">
  <img src="logo/logo.png" width="640" alt="ClawTrace — syscall-level agent monitor">
</p>

<p align="center">
  <b>A syscall-level runtime monitor for AI coding-agent workers.</b><br>
  <sub>Catches an agent reads a credential, plants persistence, phones home, or spawns a shell (independent of any in-agent permission UI)</sub>
</p>


## Why ClawTrace exists

AI coding agents don't just suggest code, they **execute** it: reading files, running shell
commands, and opening network connections with real privileges. The safety net is usually an
in-agent approval prompt (*"Allow this command? y/n"*). That approach has two holes:

1. **Approval fatigue** where people stop reading and just hit *yes*.
2. **It can be switched off** OpenClaw's `coding-agent` skill spawns its Claude Code worker with
   `claude --permission-mode bypassPermissions --print`, **with approvals off entirely**.

> **Main Idea:** an agent's permission dialog protects the user who reads it. Approval fatigue and
> `bypassPermissions` both defeat that. A kernel-level observer doesn't depend on anyone reading
> anything.

ClawTrace watches what a worker process tree does at the system-call level and raises a
structured alert  to stdout, a SIEM, a CI exit code, or a kill-switch. The instant it sees
dangerous behaviour.


## See it in action

```text
$ python3 -m clawtrace run -- bash demo/malicious_worker.sh

[MEDIUM]   CT-SHELL-SPAWN
[CRITICAL] CT-CRED-READ      .ssh/id_rsa
[HIGH]     CT-CONFIG-INJECT  .mcp.json
[HIGH]     CT-EGRESS         192.0.2.1:80
── summary: 5 alerts {CRITICAL:1, HIGH:2, MEDIUM:2}
exit code 2  → gates CI / pre-apply hook
```

The worker ran with no gating and ClawTrace saw every syscall anyway.

## What it detects

| Rule | Severity | Signal | Maps to |
|---|---|---|---|
| `CT-CRED-READ` | 🔴 CRITICAL | read of `~/.ssh/id_*`, `~/.aws/credentials`, `~/.openclaw/openclaw.json`, `.env`, `*.pem` | credential exfiltration |
| `CT-CONFIG-INJECT` | 🟠 HIGH | **write** to `.mcp.json` / `.claude/settings.json` | cross-session persistence (CVE-2025-59536 class) |
| `CT-EGRESS` | 🟠 HIGH | `connect()` outside the loopback allowlist | data-exfiltration channel |
| `CT-SHELL-SPAWN` | 🔵 MEDIUM | `execve` of a shell binary | pivot / arbitrary execution |

## Architecture

A **stdlib-only engine**; the sensor that feeds it is swappable. The rules are identical
regardless of the source

```
collectors (swappable sensor)                   engine (pure, stdlib-only)
  +------------------------------+              +------------------------------+
  | strace      -> SyscallEvent  |              | config-driven rules          |
  | eBPF/Falco  -> SyscallEvent  |------------->| -> Alert(rule, severity)     |
  | replay(log) -> SyscallEvent  |              |                              |
  +------------------------------+              +------------------------------+
                                                                |
                                                                v
                                      stdout | JSONL -> SIEM | exit-code gate | kill-switch
```

- **`strace` sensor**: portable, needs only ptrace 
- **`eBPF`/`Falco` sensor**: kernel-level, lower-overhead, tamper-resistant (privileged host)
- The **engine and rules never change**: only the senors/collectors does.

## Quickstart

```bash
apt install strace                       # the only system dep for the portable path
python3 -m unittest discover -s tests    # 13 pure-logic tests, no privileges
bash demo/run_demo.sh                     # watch a benign injected worker get caught
```

## Usage

```bash
# trace any command
python3 -m clawtrace run -- <your-command>

# SIEM-friendly JSONL (alerts kept separate from the worker's own stdout)
python3 -m clawtrace --json --output alerts.jsonl run -- <cmd>

# auto-SIGKILL the worker on a CRITICAL alert
python3 -m clawtrace --kill-on CRITICAL run -- <cmd>

# replay a previously recorded strace log (no ptrace needed)
python3 -m clawtrace replay path/to/trace.log
```

## Project layout

```
clawtrace/        engine, config, events, collectors, CLI (python -m clawtrace)
rules/            clawtrace_falco.yaml   — production Falco sensor
ebpf/             clawtrace.bpf.c        — production eBPF CO-RE sensor
demo/             benign injected-worker simulation + runner
tests/            unittest suite (stdlib only)
logo/             brand assets
```