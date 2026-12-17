# KernelGuard — Week 1 Architecture

## 1. Purpose and Week 1 boundary

KernelGuard runs a target program while an eBPF program observes selected system-call entry points in the Linux kernel. In enforce mode, configured violations can be denied at the syscall entry point; in monitor mode, the program reports would-be violations without denying them.

**Week 1 focus:** understand and verify the eBPF/BCC foundation, especially `execve` and `execveat` hooks, controller loading/attachment, and the perf-event path from kernel to Python. The supplied starter repository already contains broader file, network, and `io_uring` hooks; those are shown as existing surrounding architecture, not as newly implemented Week 1 work.

## 2. High-level architecture

```mermaid
flowchart TD
    U[User / Operator] --> CLI[CLI: kernelguard run]
    CLI --> POL[policy.py\nLoad JSON + CLI flags\nValidate Policy]
    POL --> CTRL[controller.py: Guard]
    CTRL -->|BCC Python API| LOADER[BCC BPF loader/compiler]
    LOADER --> SRC[kernelguard/bpf/kernelguard.c]
    CTRL --> MAPS[Configure BPF maps\nconfig + policy tries + scope]
    CTRL --> CG[cgroup.py\nCreate sandbox cgroup when available]
    CTRL --> CHILD[Fork target process\nregister PID/TGID + arm via pipe]
    CHILD -->|exec target| KERNEL

    subgraph KERNEL[Linux Kernel]
      HOOKS[kprobes on syscall entry\nWeek 1 focus: execve + execveat]
      SCOPE[is_target()\ncgroup ID or PID target map]
      DECIDE[Exec path policy decision\nallow / deny / default]
      OVERRIDE[bpf_override_return\nreturn -EPERM in enforce mode]
      PERF[events perf buffer]
      HOOKS --> SCOPE --> DECIDE
      DECIDE --> OVERRIDE
      DECIDE --> PERF
      OVERRIDE --> PERF
    end

    PERF -->|perf callback| CTRL
    CTRL --> DECODE[events.py\nDecode kernel event struct]
    DECODE --> CB[CLI event callback]
    CB --> ALERT[Readable stderr alert]
    CB --> JSONL[Optional JSONL audit log]
    CTRL --> CLEAN[Cleanup: detach BPF hooks\nand remove sandbox cgroup]
```

## 3. Component responsibilities

| Component | Responsibility in the current repository | Week 1 relevance |
|---|---|---|
| `kernelguard/cli.py` | Parses `run`, `doctor`, `check-policy`, and `cleanup`; combines policy file and CLI flags; resolves target and runtime mode. | Entry point that starts the guard and consumes events. |
| `kernelguard/policy.py` | Loads and validates JSON policy; validates path/CIDR/port values; prepares rules for kernel maps. | Supplies the execution policy used by the exec hooks. |
| `kernelguard/controller.py` | Uses BCC to compile/load C source, configure maps, attach kprobes, start the target, poll perf events, and clean up. | Main BCC integration layer. |
| `kernelguard/bpf/kernelguard.c` | Kernel-side syscall probes, target-scope check, rule lookup, allow/deny decision, and perf-event submission. | Contains `syscall__execve` and `syscall__execveat`. |
| `kernelguard/events.py` | Converts the BCC event structure into a Python `Event`; formats alerts and JSONL records. | Receives and presents eBPF events. |
| `kernelguard/cgroup.py` | Creates a cgroup v2 scope, moves target PID into it, kills leftovers, and removes the cgroup. | Ensures descendants can be included in the target scope. |
| `kernelguard/doctor.py` | Checks OS, kernel version, root, BCC import, kernel config, cgroup v2, and lockdown status. | Checks whether live eBPF testing is feasible. |

## 4. Runtime sequence: execution-hook path

1. The operator runs `kernelguard run ...`.
2. The CLI loads a JSON policy if supplied, layers CLI flags over it, and validates the resulting `Policy`.
3. `Guard.load()` imports BCC, checks root privileges, optionally creates a cgroup, and compiles/loads `kernelguard.c`. Enforce mode passes `-DKG_CAN_BLOCK=1`; monitor mode does not.
4. The controller writes configuration and policy entries into BPF maps, including the execution allow/deny LPM tries and the target-scope information.
5. The controller attaches syscall kprobes. `execve` is an essential hook for enforce mode; if an essential hook cannot attach, the guard refuses to run in enforce mode.
6. The controller forks the child. The child enters the cgroup if enabled, drops to the selected unprivileged user where configured, sets `NO_NEW_PRIVS`, and waits on a pipe. The parent registers the child in the BPF target and `first_exec` maps, then releases the child.
7. The child's initial `execve` is treated as the launch operation and skipped once using `first_exec`. Later `execve` and `execveat` calls from the target are checked against execution path rules.
8. When a decision produces an event, the eBPF program submits an `event_t` record to the `events` perf buffer. In enforce mode, a denied operation can be overridden with `-EPERM`; in monitor mode, the event is reported without blocking.
9. BCC invokes the controller's perf callback. `events.py` decodes the event and the CLI prints an alert and/or appends a JSONL audit record.
10. When the target exits or is stopped, the controller drains trailing events, detaches BPF programs, and removes the sandbox cgroup.

## 5. Execution policy decision path

For `execve` and `execveat`, the current eBPF code follows this simplified path:

```text
execve / execveat entry
          |
          v
    is_target() ?  -------- no ------> return without handling
          |
         yes
          |
          v
  first_exec marker present? -- yes --> delete marker; allow launch exec
          |
          no
          |
          v
  read executable path from user memory
          |
          v
  unsafe / relative path check
          |
          v
  exec_deny LPM lookup, then exec_allow LPM lookup
          |
          v
  apply default policy if no rule matched
          |
          +---- no violation ----> event: allowed
          |
          +---- violation + monitor mode --> event: WOULD-BLOCK; continue
          |
          +---- violation + enforce mode --> bpf_override_return(-EPERM)
                                            event: BLOCKED
```

The C implementation checks the explicit deny trie first, then the allow trie, then the configured default. The path-policy logic also treats unverifiable/unsafe paths conservatively according to the configured relative-path behavior.

## 6. Scope and BPF maps

The current eBPF source declares maps for:

- `cfg`: scalar runtime configuration such as enforce mode, default-deny switches, cgroup ID, and write/network toggles.
- `targets`: PID/TGID membership for the PID-tree fallback.
- `first_exec`: one-time marker used to skip the target's initial launch `execve`/`execveat`.
- `exec_allow` and `exec_deny`: LPM tries for executable path rules.
- `file_allow` and `file_deny`: LPM tries for write-related path rules.
- `net4_allow`, `net4_deny`, `net6_allow`, `net6_deny`, and `net_ports`: network destination rules.
- `events`: perf output channel for kernel-to-user-space event delivery.
- per-CPU scratch maps: temporary storage for event and path-key construction.

Target scope is checked using the sandbox cgroup ID when configured. If cgroup scoping is unavailable or disabled, the source has PID-tree tracking through `sched_process_fork` and `sched_process_exit` tracepoints.

## 7. Week 1 verification plan

### Python-side checks

Run from the repository root:

```bash
python3 -m pip install -e '.[dev]'
python3 -m pytest -q
```

The Week 1 mock-based tests verify hook registration, controller attachment, fail-closed behavior for the essential `execve` hook, event decoding/callback delivery, and lost perf-event accounting. These tests do **not** prove that a live kernel accepted the BPF program or blocked a real process.

### Linux/BCC environment checks

Run on the Linux host or Linux VM intended for the live demo:

```bash
uname -a
id
python3 -c 'import bcc; print(bcc.__file__)'
sudo kernelguard doctor
```

For a live enforce-mode demonstration, verify that the host has the required kernel/BCC support, cgroup v2 as applicable, and `CONFIG_BPF_KPROBE_OVERRIDE=y`. If enforce prerequisites are missing, use monitor mode for a non-blocking smoke test and report the limitation accurately.

## 8. Security boundaries and known limitations

- The current project uses kprobes on syscall entry and `bpf_override_return`; enforce mode requires kernel support for kprobe override and the relevant error-injection configuration.
- The README documents TOCTOU risk: a user-space path string can change after the probe reads it. Path-string checks also do not fully resolve symlinks or all `dirfd`/relative-path semantics.
- The current README lists unpoliced cases including `sendmmsg`, AF_UNIX connections, and writes through already-open file descriptors.
- `vfs_write` is used for audit tracing, not blocking.
- The implementation is not a complete protection boundary against a privileged/root attacker or kernel compromise. Do not describe mocked tests as live kernel enforcement.

## 9. Week 1 completion evidence

Record these separately in the work log:

1. Python test output and exact pass count.
2. `kernelguard doctor` output from the intended Linux environment.
3. Whether BCC compiled and attached the execution hooks successfully.
4. A monitor or enforce demo showing an `execve` event and its resulting state.
5. Whether the test was mocked, live monitor-only, or live enforce mode.
