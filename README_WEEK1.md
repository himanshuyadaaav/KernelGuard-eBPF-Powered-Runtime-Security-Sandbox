# KernelGuard – Week 1 Work Log

## Scope from the project assignment README

Week 1 is **eBPF foundations + BCC integration**. The project README maps this
work to `kernelguard/bpf/kernelguard.c` (the `execve` hook) and
`kernelguard/controller.py` (the perf-event stream).

## Initial code audit

The supplied starter project already contains the principal Week 1 components:

- `kernelguard/bpf/kernelguard.c`: `syscall__execve` and `syscall__execveat`
  use the process-scope check, skip the first launch `execve` marker, and pass
  subsequent execution paths through the exec policy check.
- `kernelguard/controller.py`: the BCC controller compiles and loads the C
  source, attaches syscall kprobes, opens the `events` perf buffer, decodes
  incoming records, and forwards them to the registered `on_event` callback.
- `kernelguard/events.py`: decodes kernel event records and formats readable
  alerts / JSONL records.
- `kernelguard/doctor.py`: reports Linux, kernel, root, BCC, kernel config,
  cgroup v2, and lockdown prerequisites.

This Week 1 work therefore focuses on verification and regression coverage,
not rewriting code that is already present in the starter project.

## Week 1 regression tests

`tests/test_week1_ebpf.py` adds mock-based checks for:

1. `execve` and `execveat` hook registration and the essential-hook guard.
2. Controller attachment of both execution hooks.
3. Fail-closed behavior if the essential `execve` hook cannot attach in
   enforce mode.
4. Decoding an `execve` perf event and delivering it to the Python callback.
5. Accumulation of lost perf-buffer events.

These checks mock BCC and do not require root or a live kernel BPF subsystem.
They establish Python-side wiring only.

## Run the Python tests

From the repository root:

```bash
python3 -m pip install -e '.[dev]'
python3 -m pytest -q
```

## Verify the Linux/BCC environment

Run on the actual Linux machine or supported Linux VM/WSL kernel intended for
the live eBPF demonstration:

```bash
uname -a
id
python3 -c 'import bcc; print(bcc.__file__)'
sudo kernelguard doctor
```

For a real enforcement run, `kernelguard doctor` must show the needed BCC and
kernel capabilities. The project README states Linux >= 5.5 minimum (>= 5.8
recommended), root, BCC, cgroup v2, and `CONFIG_BPF_KPROBE_OVERRIDE=y` for
enforce mode. If enforce-mode prerequisites are absent, use monitor mode only
for a non-blocking smoke test; do not claim kernel enforcement has been
verified.

## Current verification status

- Starter-project test suite before Week 1 additions: **39 passed**.
- Live eBPF attach / execve deny demonstration: **not yet verified**. It must
  be run on the user's actual Linux/BCC environment and recorded separately
  from mocked unit tests.

## Evidence to capture for the weekly review

- `python3 -m pytest -q` output.
- `sudo kernelguard doctor` output from the development Linux environment.
- A monitor-mode or enforce-mode `execve` demo, depending on doctor results.
- A JSONL or terminal event showing the process, executable path, and
  allowed / WOULD-BLOCK / BLOCKED state.

## Security note

An eBPF syscall hook is a kernel-level control point, but the current project
uses kprobes and has documented limitations (including TOCTOU and path
resolution caveats). Do not describe this as a complete production sandbox.
