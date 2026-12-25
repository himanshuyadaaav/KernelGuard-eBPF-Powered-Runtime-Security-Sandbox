"""Event decoding + alert formatting (no bcc dependency)."""
from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
from dataclasses import asdict, dataclass

# --- keep in sync with kernelguard/bpf/kernelguard.c (tests enforce this) ---
OPS = [
    "OP_OPEN", "OP_CREAT", "OP_TRUNCATE", "OP_UNLINK", "OP_RENAME",
    "OP_MKDIR", "OP_SYMLINK", "OP_CONNECT", "OP_SENDTO", "OP_SENDMSG",
    "OP_SOCKET", "OP_EXECVE", "OP_EXECVEAT", "OP_IOURING", "OP_VFS_WRITE"
]

REASONS = [
    "R_NONE", "R_RELATIVE", "R_UNSAFE_PATH", "R_DENY_RULE",
    "R_DEFAULT", "R_SOCKET", "R_IOURING"
]

CFG = [
    "CFG_ENFORCE", "CFG_NET_DENY", "CFG_FILE_DENY", "CFG_EXEC_DENY",
    "CFG_REL_DENY", "CFG_CGROUP", "CFG_HAS_PORTS",
    "CFG_BLOCK_SOCKETS", "CFG_TRACE_WRITES", "CFG_BLOCK_URING"
]

OP = {name: i + 1 for i, name in enumerate(OPS)}
CFG_IDX = {name: i for i, name in enumerate(CFG)}

OP_LABEL = {
    1: "open(write)",
    2: "creat",
    3: "truncate",
    4: "unlink/rmdir",
    5: "rename",
    6: "mkdir",
    7: "symlink",
    8: "connect",
    9: "sendto",
    10: "sendmsg",
    11: "socket",
    12: "execve",
    13: "execveat",
    14: "io_uring_setup",
    15: "write"
}

CATEGORY = {
    **{i: "file" for i in (1, 2, 3, 4, 5, 6, 7, 15)},
    **{i: "net" for i in (8, 9, 10, 11)},
    12: "exec",
    13: "exec",
    14: "uring"
}

REASON_TEXT = {
    0: "allowed",
    1: "relative path (cannot verify)",
    2: "unsafe path (../, //, too long)",
    3: "matches deny rule",
    4: "default-deny",
    5: "network sockets blocked",
    6: "io_uring blocked"
}


@dataclass
class Event:
    ts: float
    pid: int
    tgid: int
    comm: str
    op: int
    blocked: bool
    reason: int
    target: str

    @property
    def category(self) -> str:
        return CATEGORY.get(self.op, "other")

    @property
    def violation(self) -> bool:
        return self.reason != 0

    @property
    def state(self) -> str:
        if self.blocked:
            return "BLOCKED"
        return "WOULD-BLOCK" if self.violation else "allowed"

    def to_json(self) -> str:
        d = asdict(self)

        d.update(
            category=self.category,
            syscall=OP_LABEL.get(self.op, str(self.op)),
            state=self.state,
            reason_text=REASON_TEXT.get(self.reason, "?")
        )

        # Preserve Hindi and other Unicode characters in readable form.
        return json.dumps(d, ensure_ascii=False)


def _ip(raw: bytes, family: int) -> str:
    if family == 2:
        return str(ipaddress.IPv4Address(raw[:4]))

    address = ipaddress.IPv6Address(raw[:16])
    return str(address.ipv4_mapped or address)


def decode(ev, boot_offset: float = 0.0) -> Event:
    """Decode a BCC event structure into a Python Event."""

    op = int(ev.op)

    comm = (
        bytes(ev.comm)
        .split(b"\0", 1)[0]
        .decode(errors="replace")
    )

    if CATEGORY.get(op) == "net" and op != OP["OP_SOCKET"]:
        ip = _ip(
            bytes(bytearray(ev.addr)),
            int(ev.family)
        )

        target = (
            f"[{ip}]:{int(ev.port)}"
            if ":" in ip
            else f"{ip}:{int(ev.port)}"
        )

    elif op == OP["OP_SOCKET"]:
        target = f"family={int(ev.extra)}"

    elif op == OP["OP_IOURING"]:
        target = f"entries={int(ev.extra)}"

    else:
        target = (
            bytes(ev.path)
            .split(b"\0", 1)[0]
            .decode(errors="replace")
        )

        if op == OP["OP_VFS_WRITE"]:
            target += f" ({int(ev.extra)} bytes)"

    return Event(
        ts=boot_offset + int(ev.ts) / 1e9,
        pid=int(ev.pid),
        tgid=int(ev.tgid),
        comm=comm,
        op=op,
        blocked=bool(ev.blocked),
        reason=int(ev.reason),
        target=target
    )


def _colors(enabled: bool):
    if not enabled:
        return {
            key: ""
            for key in ("red", "yel", "grn", "dim", "bold", "rst")
        }

    return {
        "red": "\033[1;31m",
        "yel": "\033[1;33m",
        "grn": "\033[32m",
        "dim": "\033[2m",
        "bold": "\033[1m",
        "rst": "\033[0m"
    }


def use_color(stream=None) -> bool:
    stream = stream or sys.stderr
    return stream.isatty() and "NO_COLOR" not in os.environ


def format_alert(ev: Event, color: bool = False) -> str:
    c = _colors(color)

    if ev.state == "BLOCKED":
        badge = f"{c['red']}✖ BLOCKED    {c['rst']}"

    elif ev.state == "WOULD-BLOCK":
        badge = f"{c['yel']}! WOULD-BLOCK{c['rst']}"

    else:
        badge = f"{c['grn']}✔ allowed    {c['rst']}"

    why = (
        f"  {c['dim']}[{REASON_TEXT.get(ev.reason, '?')}]{c['rst']}"
        if ev.violation
        else ""
    )

    return (
        f"{c['bold']}[KernelGuard]{c['rst']} "
        f"{badge} "
        f"{OP_LABEL.get(ev.op, ev.op):<14} "
        f"{ev.comm}[{ev.pid}] → {ev.target}{why}"
    )


class JsonlLogger:
    """Append JSONL audit events with automatic resource cleanup."""

    def __init__(self, path: str):
        self._f = open(path, "a", buffering=1, encoding="utf-8")

    def write(self, ev: Event) -> None:
        self._f.write(ev.to_json() + "\n")

    def close(self) -> None:
        if not self._f.closed:
            self._f.close()

    def __enter__(self) -> "JsonlLogger":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        self.close()
        return False


def boot_offset() -> float:
    """Convert CLOCK_MONOTONIC ns to wall-clock seconds."""
    return time.time() - time.monotonic()