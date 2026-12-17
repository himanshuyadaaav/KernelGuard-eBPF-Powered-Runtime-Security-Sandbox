"""cgroup v2 integration: a per-run cgroup scopes tracing to the target's process tree.

The kernel-side filter compares bpf_get_current_cgroup_id() with the id of the
cgroup created here, so every descendant is covered automatically, including
double-forked/daemonised children that PID tracking could lose.
"""
from __future__ import annotations

import os
import secrets
import signal
import time
from pathlib import Path

CGROOT = Path(os.environ.get("KERNELGUARD_CGROOT", "/sys/fs/cgroup"))
PREFIX = "kernelguard-"


def available(root: Path | None = None) -> bool:
    return ((root or CGROOT) / "cgroup.controllers").is_file()


def _own_cgroup(root: Path) -> Path:
    """Create sandboxes beside us (works under systemd Delegate=yes), else at root."""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                p = root / line[3:].strip().lstrip("/")
                if p.is_dir():
                    return p
    except OSError:
        pass
    return root


class SandboxCgroup:
    def __init__(self, root: Path | None = None):
        self.root = Path(root) if root else CGROOT
        self.path: Path | None = None

    def create(self) -> int:
        """Create the cgroup and return its id (the cgroupfs inode number)."""
        self.path = _own_cgroup(self.root) / f"{PREFIX}{os.getpid()}-{secrets.token_hex(3)}"
        self.path.mkdir()
        return self.path.stat().st_ino

    def add_pid(self, pid: int) -> None:
        (self.path / "cgroup.procs").write_text(str(pid))

    def pids(self) -> list[int]:
        try:
            return [int(x) for x in (self.path / "cgroup.procs").read_text().split()]
        except (OSError, AttributeError):
            return []

    def kill_all(self, timeout: float = 3.0) -> None:
        if self.path is None:
            return
        kill = self.path / "cgroup.kill"
        deadline = time.monotonic() + timeout
        while self.pids() and time.monotonic() < deadline:
            if kill.exists():
                try:
                    kill.write_text("1")
                except OSError:
                    pass
            else:
                for pid in self.pids():
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass
            time.sleep(0.05)

    def cleanup(self) -> None:
        if self.path is None:
            return
        self.kill_all()
        for _ in range(40):
            try:
                self.path.rmdir()
                break
            except FileNotFoundError:
                break
            except OSError:
                time.sleep(0.05)
        self.path = None


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def remove_stale(root: Path | None = None) -> list[Path]:
    """Remove leftover kernelguard-<pid>-* cgroups whose owner is gone and that are empty."""
    root = Path(root) if root else CGROOT
    removed = []
    for base in {root, _own_cgroup(root)}:
        for p in base.glob(PREFIX + "*"):
            try:
                owner = int(p.name[len(PREFIX):].split("-")[0])
            except ValueError:
                continue
            if _pid_alive(owner):
                continue
            try:
                p.rmdir()
                removed.append(p)
            except OSError:
                pass
    return removed
