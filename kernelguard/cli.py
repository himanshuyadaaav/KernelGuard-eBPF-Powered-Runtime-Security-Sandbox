"""kernelguard CLI.

    kernelguard run untrusted.py --block-network
    kernelguard run untrusted.py --allow-write /tmp/work/ --block-exec -- script-arg1
    kernelguard run --policy policy.json untrusted.py
    kernelguard doctor | check-policy FILE | cleanup

Everything after a bare `--` is passed to the target unchanged.
"""
from __future__ import annotations
from contextlib import nullcontext
import argparse
import os
import pwd
import shutil
import sys

from . import __version__
from .events import Event, JsonlLogger, format_alert, use_color
from .policy import Policy, PolicyError, load, parse_network

EXIT_VIOLATION = 77


def _run_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kernelguard run", description="Run a program under kernel-level (eBPF) policy.")
    p.add_argument("target", help="script (.py is run with this python) or executable")
    g = p.add_argument_group("policy (flags are layered on top of --policy)")
    g.add_argument("-p", "--policy", metavar="FILE", help="JSON policy file")
    g.add_argument("--block-network", action="store_true",
                   help="deny all IPv4/IPv6 network access (sockets are refused)")
    g.add_argument("--allow-net", action="append", default=[], metavar="CIDR",
                   help="allow this address/CIDR (implies default-deny network); repeatable")
    g.add_argument("--allow-port", action="append", default=[], type=int, metavar="PORT",
                   help="restrict allowed destinations to these ports; repeatable")
    g.add_argument("--block-write", action="store_true",
                   help="deny all file writes/creates/renames/unlinks")
    g.add_argument("--allow-write", action="append", default=[], metavar="PATH",
                   help="allow writes under PATH (implies default-deny writes); repeatable")
    g.add_argument("--deny-write", action="append", default=[], metavar="PATH",
                   help="always deny writes under PATH; repeatable")
    g.add_argument("--block-exec", action="store_true",
                   help="deny spawning any further program")
    g.add_argument("--deny-exec", action="append", default=[], metavar="PATH",
                   help="deny executing PATH; repeatable")
    g.add_argument("--relative-paths", choices=("allow", "deny"),
                   help="how to treat relative paths in write/exec syscalls "
                        "(default: deny when any path rule is active)")
    o = p.add_argument_group("runtime")
    o.add_argument("--monitor", action="store_true",
                   help="log only (IDS mode): report would-be blocks but never block")
    o.add_argument("--trace-writes", action="store_true", help="also log every vfs_write")
    o.add_argument("--no-cgroup", action="store_true", help="track by PID tree instead of cgroup v2")
    o.add_argument("--user", metavar="USER", help="run the target as this user (default: $SUDO_USER)")
    o.add_argument("--as-root", action="store_true", help="really run the target as root (unsafe)")
    o.add_argument("--log", metavar="FILE", help="append JSON-lines events to FILE")
    o.add_argument("-v", "--verbose", action="store_true", help="also print allowed events")
    o.add_argument("-q", "--quiet", action="store_true", help="no alert output (use with --log)")
    o.add_argument("--strict", action="store_true",
                   help=f"exit {EXIT_VIOLATION} if any violation occurred")
    o.add_argument("--dry-run", action="store_true", help="print effective policy and exit")
    return p


def build_policy(args) -> Policy:
    pol = load(args.policy) if args.policy else Policy()
    if args.block_network:
        pol.network.default = "deny"
    if args.allow_net:
        pol.network.default = "deny"
        pol.network.allow += [parse_network(x) for x in args.allow_net]
    pol.network.ports += args.allow_port
    if args.block_write:
        pol.files.default = "deny"
    if args.allow_write:
        pol.files.default = "deny"
        pol.files.allow += args.allow_write
    pol.files.deny += args.deny_write
    if args.block_exec:
        pol.exec.default = "deny"
    pol.exec.deny += args.deny_exec
    if args.relative_paths:
        pol.relative_paths = args.relative_paths
    return pol.validate()


def resolve_command(target: str, script_args: list[str]) -> list[str]:
    path = target if os.sep in target else (shutil.which(target) or target)
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"no such file: {target}")
    if path.endswith(".py") or not os.access(path, os.X_OK):
        return [os.path.realpath(sys.executable), path, *script_args]
    return [path, *script_args]


def resolve_user(args) -> tuple[int | None, int | None, str]:
    if os.geteuid() != 0:
        return None, None, "current user"
    if args.as_root:
        return None, None, "root"
    name = args.user or os.environ.get("SUDO_USER")
    if not name:
        raise PolicyError("refusing to run untrusted code as root; pass --user NAME "
                          "(or run via sudo), or --as-root if you really mean it")
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        raise PolicyError(f"unknown user: {name}") from None
    if pw.pw_uid == 0:
        raise PolicyError("--user resolves to root; use --as-root explicitly")
    return pw.pw_uid, pw.pw_gid, name


def cmd_run(argv: list[str], script_args: list[str]) -> int:
    parser = _run_parser()
    args = parser.parse_intermixed_args(argv)
    try:
        policy = build_policy(args)
        cmd = resolve_command(args.target, script_args)
    except (PolicyError, FileNotFoundError) as e:
        print(f"kernelguard: {e}", file=sys.stderr)
        return 2

    mode = "MONITOR (log only)" if args.monitor else "ENFORCE"
    if args.dry_run:
        print(f"mode    : {mode}\ncommand : {' '.join(cmd)}")
        print("\n".join(policy.summary()))
        return 0

    from .controller import Guard, GuardError          # lazy: needs bcc
    try:
        uid, gid, uname = resolve_user(args)
    except PolicyError as e:
        print(f"kernelguard: {e}", file=sys.stderr)
        return 2

    color = use_color()
    stats = {"blocked": 0, "violations": 0, "events": 0}

    logger_context = JsonlLogger(args.log) if args.log else nullcontext(None)

    with logger_context as logger:

        def on_event(ev: Event) -> None:
            stats["events"] += 1

            if ev.violation:
                stats["violations"] += 1

            if ev.blocked:
                stats["blocked"] += 1

            if logger:
                logger.write(ev)

            if not args.quiet and (ev.violation or args.verbose):
                print(format_alert(ev, color), file=sys.stderr, flush=True)

        guard = Guard(
            policy,
            enforce=not args.monitor,
            use_cgroup=not args.no_cgroup,
            trace_writes=args.trace_writes,
            on_event=on_event
        )

        try:
            guard.load()

            if not args.quiet:
                print(
                    f"[KernelGuard] mode={mode} "
                    f"scope={'cgroup' if guard.sandbox else 'pid-tree'} "
                    f"user={uname} hooks={len(guard.attached)}"
                    + (
                        f" (unavailable here: {', '.join(guard.missing)})"
                        if guard.missing else ""
                    ),
                    file=sys.stderr
                )

            rc = guard.run(cmd, uid, gid)

        except GuardError as e:
            print(f"kernelguard: {e}", file=sys.stderr)
            return 3

        finally:
            guard.cleanup()

    if not args.quiet:
        lost = f", {guard.lost} events lost" if guard.lost else ""
        print(f"[KernelGuard] done: exit={rc} events={stats['events']} "
              f"violations={stats['violations']} blocked={stats['blocked']}{lost}", file=sys.stderr)
    if args.strict and stats["violations"]:
        return EXIT_VIOLATION
    return rc


def cmd_doctor(_argv: list[str]) -> int:
    from .doctor import run_checks
    bad = 0
    for status, name, detail in run_checks():
        mark = {"OK": "✔", "WARN": "!", "FAIL": "✖"}[status]
        print(f" {mark} {name:<26} {detail}")
        bad += status == "FAIL"
    return 1 if bad else 0


def cmd_check_policy(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: kernelguard check-policy FILE", file=sys.stderr)
        return 2
    try:
        pol = load(argv[0])
    except PolicyError as e:
        print(f"invalid: {e}", file=sys.stderr)
        return 1
    print("valid\n" + "\n".join(pol.summary()))
    return 0


def cmd_cleanup(_argv: list[str]) -> int:
    from .cgroup import remove_stale
    for p in remove_stale():
        print(f"removed {p}")
    return 0


COMMANDS = {"run": None, "doctor": cmd_doctor, "check-policy": cmd_check_policy,
            "cleanup": cmd_cleanup}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if argv else 2
    if argv[0] == "--version":
        print(f"kernelguard {__version__}")
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd not in COMMANDS:
        print(f"kernelguard: unknown command {cmd!r}\n\n{__doc__.strip()}", file=sys.stderr)
        return 2
    if cmd == "run":
        script_args: list[str] = []
        if "--" in rest:
            i = rest.index("--")
            rest, script_args = rest[:i], rest[i + 1:]
        return cmd_run(rest, script_args)
    return COMMANDS[cmd](rest)


if __name__ == "__main__":
    sys.exit(main())
