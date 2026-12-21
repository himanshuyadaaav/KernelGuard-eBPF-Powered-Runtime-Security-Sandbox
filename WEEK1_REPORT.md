# KernelGuard – Week 1 Technical Report

## 1. Project Overview

Project: KernelGuard – eBPF-Powered Runtime Security Sandbox

Internship Domain: Python Development

Week 1 Focus: Architecture Understanding, eBPF Integration and Runtime Monitoring.

## 2. Development Environment

- Operating System: Ubuntu 26.04.1 LTS
- Environment: Windows Subsystem for Linux 2
- Linux Kernel: 6.18.58.1-microsoft-standard-WSL2
- Python: 3.14
- BCC: Installed and verified
- GCC: Installed

## 3. Work Completed

- Reviewed the existing KernelGuard project architecture.
- Verified the Python BCC integration.
- Installed the Linux development dependencies.
- Executed the KernelGuard Doctor compatibility checks.
- Verified the initialization of 22 hooks.
- Tested live execve event monitoring.
- Tested live execveat event monitoring.
- Verified event decoding and JSONL logging.
- Added Week 1 regression tests and architecture documentation.
- Added JSONL audit logging regression tests.
- Verified JSON serialization of audit events.
- Tested appending multiple events across separate logger sessions.

## 4. Automated Testing

Command:

`python3 -m pytest -v`

Result:

**46 tests passed in 0.54 seconds.**

All automated tests passed successfully.

## 5. Live eBPF Monitoring Results

### execve Monitoring

Captured execution events involving:

- Python interpreter
- `/bin/sh`
- `/usr/bin/id`

Result: 3 events captured.

### execveat Monitoring

Captured an execveat event targeting:

- `/usr/bin/id`

Result: Event successfully captured and recorded.

### Monitoring Summary

- Mode: MONITOR
- Events captured: 3 per demonstration
- Violations detected: 3 per demonstration
- Blocked operations: 0

The operations were observed and logged without blocking execution.

## 6. Evidence Files

Stored under `reports/week1/`:

- doctor-report.txt
- test-report.txt
- kernelguard-week1-events.jsonl
- kernelguard-week1-execveat.jsonl

## 7. Environment Limitations

The KernelGuard Doctor reported:

- BPF_KPROBE_OVERRIDE: Disabled
- FUNCTION_ERROR_INJECTION: Not enabled
- cgroup v2: Available
- Kernel lockdown: Not present

Consequently, enforcement mode could not be validated in this WSL environment. Monitoring mode was successfully tested.

## 8. Conclusion

Week 1 successfully established the KernelGuard development environment, verified BCC integration, passed all 46 automated tests, and demonstrated live Linux kernel event monitoring for both execve and execveat.

The next development phase will build upon this verified monitoring foundation.