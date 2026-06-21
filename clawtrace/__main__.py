"""ClawTrace CLI.

  python -m clawtrace run -- <command...>      # trace a command, alert live
  python -m clawtrace replay <strace.log>      # replay a recorded trace

Exit code is 0 if the worst alert is below --fail-severity, else 2 — so it can
gate a CI step or a pre-apply hook.
"""
from __future__ import annotations

import argparse
import json
import sys

from .config import Config, SEVERITY
from .engine import Engine
from .collectors.strace_collector import StraceCollector, parse_line

_COLOR = {"LOW": "\033[37m", "MEDIUM": "\033[33m",
          "HIGH": "\033[31m", "CRITICAL": "\033[1;41m"}
_RESET = "\033[0m"


def _emit(alert, as_json: bool, color: bool, sink=sys.stdout):
    if as_json:
        print(json.dumps(alert.as_dict()), file=sink, flush=True)
        return
    tag = f"{_COLOR.get(alert.severity,'') if color else ''}[{alert.severity}]{_RESET if color else ''}"
    print(f"{tag} {alert.rule_id}: {alert.title}", file=sink, flush=True)
    print(f"        pid={alert.pid}  {alert.detail}", file=sink, flush=True)
    print(f"        evidence: {alert.evidence}", file=sink, flush=True)


def _final(engine, as_json):
    s = engine.summary()
    if as_json:
        print(json.dumps({"clawtrace_summary": s}), flush=True)
    else:
        print(f"\n── ClawTrace summary: {s['total']} alert(s) {s['by_severity']}",
              file=sys.stderr)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="clawtrace")
    p.add_argument("--config", help="JSON config overrides")
    p.add_argument("--json", action="store_true", help="emit JSONL alerts")
    p.add_argument("--output", help="write alerts here (keeps worker stdout clean)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-severity", default="HIGH",
                   choices=list(SEVERITY), help="exit 2 at/above this severity")
    p.add_argument("--kill-on", default=None, choices=list(SEVERITY),
                   help="SIGKILL the worker at/above this severity")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("command", nargs=argparse.REMAINDER)
    rp = sub.add_parser("replay"); rp.add_argument("logfile")
    args = p.parse_args(argv)

    cfg = Config.load(args.config)
    engine = Engine(cfg)
    sink = open(args.output, 'w') if args.output else sys.stdout
    color = sink.isatty() and not args.no_color

    if args.cmd == "replay":
        with open(args.logfile, errors="replace") as fh:
            for line in fh:
                ev = parse_line(line)
                if ev:
                    for a in engine.process(ev):
                        _emit(a, args.json, color, sink)
    else:
        command = args.command
        if command and command[0] == "--":
            command = command[1:]
        if not command:
            p.error("run requires a command after --")
        collector = StraceCollector(command)
        kill_at = SEVERITY[args.kill_on] if args.kill_on else None
        for ev in collector.stream():
            for a in engine.process(ev):
                _emit(a, args.json, color, sink)
                if kill_at and SEVERITY[a.severity] >= kill_at:
                    print(f"!! kill-switch: SIGKILL worker (>= {args.kill_on})",
                          file=sys.stderr, flush=True)
                    collector.kill()

    if sink is not sys.stdout:
        sink.close()
    _final(engine, args.json)
    return 2 if engine.max_severity() >= SEVERITY[args.fail_severity] else 0


if __name__ == "__main__":
    raise SystemExit(main())
