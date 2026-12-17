"""Python BPF controller: compiles/loads the eBPF program, fills policy maps,
launches the target inside the sandbox scope and streams events.

Requires the `bcc` Python module (apt: python3-bpfcc) and root.
"""
from __future__ import annotations

import ctypes
import os
import signal
import time
from pathlib import Path
from typing import Callable

from . import cgroup as cg
from .events import CFG_IDX, Event, boot_offset, decode
from .policy import Policy, path_rule_entries

BPF_SOURCE = Path(__file__).parent / "bpf" / "kernelguard.c"

# (syscall name, bpf function). Missing syscalls (e.g. open/rename on arm64) are skipped.
SYSCALL_HOOKS = [
    ("open", "syscall__open"), ("openat", "syscall__openat"), ("openat2", "syscall__openat2"),
    ("creat", "syscall__creat"), ("truncate", "syscall__truncate"),
    ("unlink", "syscall__unlink"), ("unlinkat", "syscall__unlinkat"), ("rmdir", "syscall__rmdir"),
    ("rename", "syscall__rename"), ("renameat", "syscall__renameat"),
    ("renameat2", "syscall__renameat2"), ("mkdir", "syscall__mkdir"),
    ("mkdirat", "syscall__mkdirat"), ("symlink", "syscall__symlink"),
    ("symlinkat", "syscall__symlinkat"),
    ("connect", "syscall__connect"), ("sendto", "syscall__sendto"),
    ("sendmsg", "syscall__sendmsg"), ("socket", "syscall__socket"),
    ("io_uring_setup", "syscall__io_uring_setup"),
    ("execve", "syscall__execve"), ("execveat", "syscall__execveat"),
]
ESSENTIAL = {"openat", "connect", "execve"}   # enforcing without these = refuse to start


class GuardError(RuntimeError):
    pass


class Guard:
    def __init__(self, policy: Policy, *, enforce: bool = True, use_cgroup: bool = True,
                 trace_writes: bool = False, on_event: Callable[[Event], None] | None = None):
        self.policy = policy
        self.enforce = enforce
        self.use_cgroup = use_cgroup and cg.available()
        self.trace_writes = trace_writes
        self.on_event = on_event or (lambda e: None)
        self.bpf = None
        self.sandbox: cg.SandboxCgroup | None = None
        self.attached: list[str] = []
        self.missing: list[str] = []
        self.lost = 0
        self.child_pid: int | None = None
        self._stop_sig: int | None = None
        self._boot = boot_offset()

    # ------------------------------------------------------------------ load
    def load(self) -> None:
        try:
            from bcc import BPF
        except ImportError as e:
            raise GuardError("python 'bcc' module not found (apt install python3-bpfcc "
                             "linux-headers-$(uname -r); use the system python3)") from e
        if os.geteuid() != 0:
            raise GuardError("loading eBPF programs requires root")

        cgroup_id = 0
        if self.use_cgroup:
            self.sandbox = cg.SandboxCgroup()
            cgroup_id = self.sandbox.create()

        cflags = ["-DKG_CAN_BLOCK=1"] if self.enforce else []
        try:
            self.bpf = BPF(text=BPF_SOURCE.read_text(), cflags=cflags)
        except Exception as e:
            hint = ""
            if self.enforce:
                hint = (" (enforcing needs CONFIG_BPF_KPROBE_OVERRIDE; run `kernelguard doctor`,"
                        " or use --monitor)")
            raise GuardError(f"failed to compile/load eBPF program: {e}{hint}") from e
        self._configure(cgroup_id)
        self._attach()
        self.bpf["events"].open_perf_buffer(self._on_raw, page_cnt=128, lost_cb=self._on_lost)

    def _configure(self, cgroup_id: int) -> None:
        b, p = self.bpf, self.policy
        cfg = b["cfg"]

        def setc(name: str, val: int) -> None:
            cfg[ctypes.c_int(CFG_IDX[name])] = ctypes.c_ulonglong(int(val))

        setc("CFG_ENFORCE", self.enforce)
        setc("CFG_NET_DENY", p.network.default == "deny")
        setc("CFG_FILE_DENY", p.files.default == "deny")
        setc("CFG_EXEC_DENY", p.exec.default == "deny")
        setc("CFG_REL_DENY", p.relative_denied)
        setc("CFG_CGROUP", cgroup_id)
        setc("CFG_HAS_PORTS", bool(p.network.ports))
        setc("CFG_BLOCK_SOCKETS", p.network.blocks_all)
        setc("CFG_TRACE_WRITES", self.trace_writes)
        setc("CFG_BLOCK_URING", p.block_io_uring)

        for rules, table in ((p.files.allow, "file_allow"), (p.files.deny, "file_deny"),
                             (p.exec.allow, "exec_allow"), (p.exec.deny, "exec_deny")):
            self._fill_path_trie(b[table], rules)
        for nets, t4, t6 in ((p.network.allow, "net4_allow", "net6_allow"),
                             (p.network.deny, "net4_deny", "net6_deny")):
            for net in nets:
                self._fill_net_trie(b[t4] if net.version == 4 else b[t6], net)
        for port in p.network.ports:
            b["net_ports"][ctypes.c_ushort(port)] = ctypes.c_ubyte(1)

    @staticmethod
    def _fill_path_trie(table, rules) -> None:
        for rule in rules:
            for data, nul in path_rule_entries(rule):
                raw = data + (b"\0" if nul else b"")
                k = table.Key()
                k.prefixlen = len(raw) * 8
                ctypes.memmove(ctypes.addressof(k) + type(k).path.offset, raw, len(raw))
                table[k] = table.Leaf(1)

    @staticmethod
    def _fill_net_trie(table, net) -> None:
        k = table.Key()
        k.prefixlen = net.prefixlen
        for i, byte in enumerate(net.network_address.packed):
            k.addr[i] = byte
        table[k] = table.Leaf(1)

    def _attach(self) -> None:
        b = self.bpf
        for sysname, fn in SYSCALL_HOOKS:
            try:
                b.attach_kprobe(event=b.get_syscall_fnname(sysname), fn_name=fn)
                self.attached.append(sysname)
            except Exception:
                self.missing.append(sysname)
        if self.trace_writes:
            try:
                b.attach_kprobe(event="vfs_write", fn_name="trace_vfs_write")
                self.attached.append("vfs_write")
            except Exception:
                self.missing.append("vfs_write")
        gone = ESSENTIAL & set(self.missing)
        if gone and self.enforce:
            raise GuardError(f"could not hook essential syscalls {sorted(gone)}; refusing to run "
                             "in enforce mode (fail closed)")

    # ---------------------------------------------------------------- events
    def _on_raw(self, cpu, data, size) -> None:
        self.on_event(decode(self.bpf["events"].event(data), self._boot))

    def _on_lost(self, n) -> None:
        self.lost += n

    # ------------------------------------------------------------------- run
    def _register(self, pid: int) -> None:
        one = ctypes.c_ubyte(1)
        self.bpf["targets"][ctypes.c_uint(pid)] = one
        self.bpf["first_exec"][ctypes.c_uint(pid)] = one

    def _child(self, cmd: list[str], uid: int | None, gid: int | None, r: int, w: int) -> None:
        try:
            os.close(w)
            if self.sandbox:
                self.sandbox.add_pid(os.getpid())
            if uid is not None:
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
                try:
                    os.setuid(0)
                    os._exit(125)                     # privilege drop did not stick
                except PermissionError:
                    pass
            ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0)   # PR_SET_NO_NEW_PRIVS
            if not os.read(r, 1):                     # parent died before arming us
                os._exit(125)
            os.close(r)
            os.closerange(3, 65536)                   # don't leak bpf/perf fds to the target
            os.execv(cmd[0], cmd)
        except BaseException as e:                    # noqa: BLE001
            os.write(2, f"[KernelGuard] failed to start target: {e}\n".encode())
        os._exit(127)

    def run(self, cmd: list[str], uid: int | None = None, gid: int | None = None) -> int:
        if self.bpf is None:
            raise GuardError("load() first")
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            self._child(cmd, uid, gid, r, w)
        os.close(r)
        self.child_pid = pid
        try:
            self._register(pid)          # armed before the child may exec anything
            os.write(w, b"1")
        finally:
            os.close(w)

        def fwd(signum, _frame):
            self._stop_sig = signum
            try:
                os.kill(pid, signum)
            except ProcessLookupError:
                pass
        old = {s: signal.signal(s, fwd) for s in (signal.SIGINT, signal.SIGTERM)}
        status, stop_at = None, None
        try:
            while status is None:
                self.bpf.perf_buffer_poll(timeout=100)
                done, st = os.waitpid(pid, os.WNOHANG)
                if done:
                    status = st
                elif self._stop_sig is not None:
                    stop_at = stop_at or time.monotonic()
                    if time.monotonic() - stop_at > 5:     # polite SIGTERM wasn't enough
                        os.kill(pid, signal.SIGKILL)
            for _ in range(5):                              # drain trailing events
                self.bpf.perf_buffer_poll(timeout=50)
        finally:
            for s, h in old.items():
                signal.signal(s, h)
        return os.waitstatus_to_exitcode(status)

    # --------------------------------------------------------------- cleanup
    def cleanup(self) -> None:
        """Idempotent: detach every kprobe/tracepoint, kill leftovers, remove the cgroup."""
        if self.sandbox:
            self.sandbox.cleanup()
            self.sandbox = None
        if self.bpf is not None:
            try:
                self.bpf.cleanup()
            except Exception:
                pass
            self.bpf = None
