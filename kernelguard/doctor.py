"""`kernelguard doctor`: check the host can run KernelGuard in enforce mode."""
from __future__ import annotations

import gzip
import os
import platform
from pathlib import Path

from . import cgroup


def _kernel_config(key: str) -> str | None:
    rel = platform.release()
    for path in (Path("/proc/config.gz"), Path(f"/boot/config-{rel}")):
        try:
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt") as f:
                for line in f:
                    if line.startswith(key + "="):
                        return line.strip().split("=", 1)[1]
            return "n"
        except OSError:
            continue
    return None


def _kver() -> tuple[int, int]:
    parts = platform.release().split(".")
    try:
        return int(parts[0]), int(parts[1].split("-")[0])
    except (ValueError, IndexError):
        return (0, 0)


def run_checks() -> list[tuple[str, str, str]]:
    """Returns [(status, name, detail)] with status in OK/WARN/FAIL."""
    out = []
    add = lambda s, n, d: out.append((s, n, d))                       # noqa: E731
    add("OK" if platform.system() == "Linux" else "FAIL", "OS", platform.system())
    kv = _kver()
    add("OK" if kv >= (5, 8) else "WARN" if kv >= (5, 5) else "FAIL", "kernel",
        f"{platform.release()} (>=5.8 recommended, >=5.5 required)")
    add("OK" if os.geteuid() == 0 else "FAIL", "root", "euid=%d" % os.geteuid())
    try:
        import bcc  # noqa: F401
        add("OK", "bcc", "python module importable")
    except ImportError:
        add("FAIL", "bcc", "missing: apt install python3-bpfcc linux-headers-$(uname -r)")
    ov = _kernel_config("CONFIG_BPF_KPROBE_OVERRIDE")
    add("OK" if ov == "y" else "WARN" if ov is None else "FAIL", "BPF_KPROBE_OVERRIDE",
        {"y": "enabled (enforce mode available)", None: "config not readable; will find out at load"}
        .get(ov, "disabled: only --monitor mode will work"))
    fe = _kernel_config("CONFIG_FUNCTION_ERROR_INJECTION")
    add("OK" if fe in ("y", None) else "FAIL", "FUNCTION_ERROR_INJECTION", fe or "unknown")
    add("OK" if cgroup.available() else "WARN", "cgroup v2",
        "mounted" if cgroup.available() else "not found: falling back to PID-tree tracking")
    try:
        lock = Path("/sys/kernel/security/lockdown").read_text().strip()
        add("WARN" if "[integrity]" in lock or "[confidentiality]" in lock else "OK",
            "lockdown", lock)
    except OSError:
        add("OK", "lockdown", "not present")
    return out
