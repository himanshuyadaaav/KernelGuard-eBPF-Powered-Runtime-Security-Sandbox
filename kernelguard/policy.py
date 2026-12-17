"""JSON policy engine: parse, validate and compile policies for the kernel maps.

Pure Python (no bcc needed) so it can be unit-tested anywhere.

Schema (all sections optional, unknown keys are rejected so typos can't
silently weaken a policy):

{
  "version": 1,
  "network": {"default": "deny", "allow": ["127.0.0.0/8"], "deny": [], "ports": [443]},
  "files":   {"default": "deny", "allow": ["/tmp/sandbox/"], "deny": ["/etc/"]},
  "exec":    {"default": "allow", "deny": ["/bin/sh", "/bin/bash"]},
  "relative_paths": "deny",
  "block_io_uring": true
}

`files` governs *write-type* operations (open for write/create/truncate,
unlink, rename, mkdir, symlink). `exec` governs execve/execveat targets.
"""
from __future__ import annotations

import ipaddress
import json
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Union

MAX_PATH_BYTES = 255          # kernel key holds 256 bytes incl. NUL
Net = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_V4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")


class PolicyError(ValueError):
    pass


def parse_network(text: str) -> Net:
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise PolicyError(f"invalid address/CIDR {text!r}: {e}") from None
    if net.version == 6 and net.subnet_of(_V4_MAPPED):          # ::ffff:a.b.c.d/N
        v4 = ipaddress.IPv4Address(int(net.network_address) & 0xFFFFFFFF)
        return ipaddress.ip_network(f"{v4}/{net.prefixlen - 96}", strict=False)
    return net


def path_rule_entries(rule: str) -> list[tuple[bytes, bool]]:
    """Compile a path rule into LPM-trie entries: [(bytes, append_nul)].

    "/tmp/work/"  -> directory prefix only
    "/etc/passwd" -> the exact file (key includes NUL) AND "/etc/passwd/" subtree
    """
    if not isinstance(rule, str) or not rule.startswith("/"):
        raise PolicyError(f"path rule must be absolute: {rule!r}")
    if ".." in rule.split("/"):
        raise PolicyError(f"path rule may not contain '..': {rule!r}")
    dir_only = rule.endswith("/")
    norm = posixpath.normpath(rule)
    if norm.startswith("//"):                 # POSIX keeps a leading '//' untouched
        norm = "/" + norm.lstrip("/")
    entries: list[tuple[bytes, bool]] = []
    if norm == "/":
        entries.append((b"/", False))
    else:
        entries.append(((norm + "/").encode(), False))
        if not dir_only:
            entries.append((norm.encode(), True))
    for data, nul in entries:
        if len(data) + (1 if nul else 0) > MAX_PATH_BYTES:
            raise PolicyError(f"path rule too long (max {MAX_PATH_BYTES} bytes): {rule!r}")
    return entries


def _check_keys(d: dict, allowed: set[str], where: str) -> None:
    extra = set(d) - allowed
    if extra:
        raise PolicyError(f"unknown key(s) in {where}: {', '.join(sorted(extra))}")


def _str_list(d: dict, key: str, where: str) -> list[str]:
    v = d.get(key, [])
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise PolicyError(f"{where}.{key} must be a list of strings")
    return v


def _default(d: dict, where: str) -> str:
    v = d.get("default", "allow")
    if v not in ("allow", "deny"):
        raise PolicyError(f"{where}.default must be 'allow' or 'deny'")
    return v


@dataclass
class NetPolicy:
    default: str = "allow"
    allow: list[Net] = field(default_factory=list)
    deny: list[Net] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)

    @property
    def blocks_all(self) -> bool:
        """Default-deny with no allow rule: socket creation itself can be refused."""
        return self.default == "deny" and not self.allow


@dataclass
class PathPolicy:
    default: str = "allow"
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)


@dataclass
class Policy:
    network: NetPolicy = field(default_factory=NetPolicy)
    files: PathPolicy = field(default_factory=PathPolicy)
    exec: PathPolicy = field(default_factory=PathPolicy)
    relative_paths: str | None = None      # None = derive from other rules
    block_io_uring: bool = True

    @property
    def relative_denied(self) -> bool:
        """Relative paths can't be resolved safely in-kernel (cwd/dirfd tricks),
        so they are denied whenever any path rule is active, unless overridden."""
        if self.relative_paths is not None:
            return self.relative_paths == "deny"
        return any((self.files.default == "deny", bool(self.files.deny),
                    self.exec.default == "deny", bool(self.exec.deny)))

    def validate(self) -> "Policy":
        for pp in (self.files, self.exec):
            for r in pp.allow + pp.deny:
                path_rule_entries(r)
        for p in self.network.ports:
            if not (isinstance(p, int) and 1 <= p <= 65535):
                raise PolicyError(f"invalid port: {p!r}")
        if self.relative_paths not in (None, "allow", "deny"):
            raise PolicyError("relative_paths must be 'allow' or 'deny'")
        return self

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "network": {"default": self.network.default,
                        "allow": [str(n) for n in self.network.allow],
                        "deny": [str(n) for n in self.network.deny],
                        "ports": list(self.network.ports)},
            "files": {"default": self.files.default, "allow": list(self.files.allow),
                      "deny": list(self.files.deny)},
            "exec": {"default": self.exec.default, "allow": list(self.exec.allow),
                     "deny": list(self.exec.deny)},
            "relative_paths": "deny" if self.relative_denied else "allow",
            "block_io_uring": self.block_io_uring,
        }

    def summary(self) -> list[str]:
        n, f, x = self.network, self.files, self.exec
        out = [
            f"network : default={n.default}  allow={[str(a) for a in n.allow] or '-'}"
            f"  deny={[str(a) for a in n.deny] or '-'}  ports={n.ports or 'any'}"
            + ("  (sockets blocked entirely)" if n.blocks_all else ""),
            f"writes  : default={f.default}  allow={f.allow or '-'}  deny={f.deny or '-'}",
            f"exec    : default={x.default}  allow={x.allow or '-'}  deny={x.deny or '-'}",
            f"relative paths: {'deny' if self.relative_denied else 'allow (logged only)'}",
            f"io_uring: {'blocked' if self.block_io_uring else 'allowed'}",
        ]
        return out


def from_dict(data: dict) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("policy must be a JSON object")
    _check_keys(data, {"version", "network", "files", "exec", "relative_paths",
                       "block_io_uring"}, "policy")
    if data.get("version", 1) != 1:
        raise PolicyError("unsupported policy version")
    n = data.get("network", {})
    f = data.get("files", {})
    x = data.get("exec", {})
    for name, sec in (("network", n), ("files", f), ("exec", x)):
        if not isinstance(sec, dict):
            raise PolicyError(f"{name} must be an object")
    _check_keys(n, {"default", "allow", "deny", "ports"}, "network")
    _check_keys(f, {"default", "allow", "deny"}, "files")
    _check_keys(x, {"default", "allow", "deny"}, "exec")
    pol = Policy(
        network=NetPolicy(
            default=_default(n, "network"),
            allow=[parse_network(a) for a in _str_list(n, "allow", "network")],
            deny=[parse_network(a) for a in _str_list(n, "deny", "network")],
            ports=list(n.get("ports", [])),
        ),
        files=PathPolicy(_default(f, "files"), _str_list(f, "allow", "files"),
                         _str_list(f, "deny", "files")),
        exec=PathPolicy(_default(x, "exec"), _str_list(x, "allow", "exec"),
                        _str_list(x, "deny", "exec")),
        relative_paths=data.get("relative_paths"),
        block_io_uring=bool(data.get("block_io_uring", True)),
    )
    return pol.validate()


def load(path: str | Path) -> Policy:
    try:
        data = json.loads(Path(path).read_text())
    except OSError as e:
        raise PolicyError(f"cannot read policy {path}: {e}") from None
    except json.JSONDecodeError as e:
        raise PolicyError(f"{path}: invalid JSON: {e}") from None
    return from_dict(data)
