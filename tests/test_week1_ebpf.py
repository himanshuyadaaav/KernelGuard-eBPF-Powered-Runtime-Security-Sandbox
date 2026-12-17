"""Week 1 checks for execve hook wiring and the BCC event stream.

These tests mock BCC so they can run without root, kernel headers, or a live
BPF subsystem. They validate Python-side integration; they do not replace a
real Linux/eBPF smoke test.
"""
from types import SimpleNamespace

import pytest

from kernelguard.controller import ESSENTIAL, Guard, GuardError, SYSCALL_HOOKS
from kernelguard.events import OP
from kernelguard.policy import Policy


class FakeEventsTable:
    @staticmethod
    def event(data):
        return data


class FakeBPF:
    def __init__(self, *, fail_fn=None):
        self.fail_fn = fail_fn
        self.attach_calls = []

    @staticmethod
    def get_syscall_fnname(syscall):
        return f"__x64_sys_{syscall}"

    def attach_kprobe(self, *, event, fn_name):
        self.attach_calls.append((event, fn_name))
        if fn_name == self.fail_fn:
            raise RuntimeError(f"simulated attach failure for {fn_name}")

    def __getitem__(self, name):
        if name != "events":
            raise KeyError(name)
        return FakeEventsTable()


def fake_exec_event(**overrides):
    values = dict(
        ts=2_500_000_000,
        pid=4242,
        tgid=4242,
        comm=b"python3\0" + b"\0" * 8,
        op=OP["OP_EXECVE"],
        blocked=1,
        reason=3,
        family=0,
        port=0,
        addr=bytes(16),
        extra=0,
        path=b"/usr/bin/curl\0",
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_execve_hooks_are_registered_and_execve_is_essential():
    hooks = dict(SYSCALL_HOOKS)
    assert hooks["execve"] == "syscall__execve"
    assert hooks["execveat"] == "syscall__execveat"
    assert "execve" in ESSENTIAL


def test_controller_attaches_execve_and_execveat_hooks():
    guard = Guard(Policy(), enforce=False, use_cgroup=False)
    fake = FakeBPF()
    guard.bpf = fake

    guard._attach()

    attached = {event.rsplit("_", 1)[-1] for event, fn in fake.attach_calls}
    assert "syscall__execve" in {fn for _, fn in fake.attach_calls}
    assert "syscall__execveat" in {fn for _, fn in fake.attach_calls}
    assert "execve" in guard.attached
    assert "execveat" in guard.attached


def test_execve_hook_failure_fails_closed_in_enforce_mode():
    guard = Guard(Policy(), enforce=True, use_cgroup=False)
    guard.bpf = FakeBPF(fail_fn="syscall__execve")

    with pytest.raises(GuardError, match="essential syscalls"):
        guard._attach()

    assert "execve" in guard.missing


def test_perf_event_stream_decodes_execve_event_and_calls_handler():
    received = []
    guard = Guard(Policy(), enforce=False, use_cgroup=False, on_event=received.append)
    guard.bpf = FakeBPF()
    guard._boot = 1000.0

    guard._on_raw(0, fake_exec_event(), 0)

    assert len(received) == 1
    event = received[0]
    assert event.op == OP["OP_EXECVE"]
    assert event.category == "exec"
    assert event.target == "/usr/bin/curl"
    assert event.comm == "python3"
    assert event.state == "BLOCKED"
    assert event.ts == pytest.approx(1002.5)


def test_perf_buffer_lost_event_counter_accumulates():
    guard = Guard(Policy(), enforce=False, use_cgroup=False)

    guard._on_lost(3)
    guard._on_lost(2)

    assert guard.lost == 5
