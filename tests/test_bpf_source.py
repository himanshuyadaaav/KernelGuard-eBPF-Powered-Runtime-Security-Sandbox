"""The C program and Python mirrors of its enums must not drift apart."""
import re
from pathlib import Path
from kernelguard import events as E

SRC = (Path(__file__).parent.parent / "kernelguard/bpf/kernelguard.c").read_text()


def enum_names(prefix):
    for body in re.findall(r"enum\s*\{(.*?)\};", SRC, re.S):
        names = [n.strip().split("=")[0].strip() for n in body.split(",") if n.strip()]
        if names and names[0].startswith(prefix):
            return names
    raise AssertionError(prefix)


def test_ops_in_sync():
    assert enum_names("OP_") == E.OPS


def test_reasons_in_sync():
    assert enum_names("R_") == E.REASONS


def test_cfg_in_sync():
    assert enum_names("CFG_") == E.CFG


def test_every_hook_has_python_counterpart():
    from kernelguard.controller import SYSCALL_HOOKS
    for _sys, fn in SYSCALL_HOOKS:
        assert re.search(rf"\bint\s+{fn}\s*\(", SRC), fn
    assert "trace_vfs_write" in SRC


def test_all_maps_used_by_controller_exist():
    for name in ("cfg", "targets", "first_exec", "events", "file_allow", "file_deny", "exec_allow",
                 "exec_deny", "net4_allow", "net4_deny", "net6_allow", "net6_deny", "net_ports"):
        assert re.search(rf"BPF_\w+\(\s*{name}\s*[,)]", SRC), name


def test_path_key_size_matches_policy_limit():
    from kernelguard.policy import MAX_PATH_BYTES
    assert f"#define PATH_MAX_K {MAX_PATH_BYTES + 1}" in SRC
