import pytest
from kernelguard import cli
from kernelguard.policy import PolicyError


def parse(*argv):
    return cli._run_parser().parse_intermixed_args(list(argv))


def test_example_from_assignment_option_after_target():
    a = parse("untrusted.py", "--block-network")
    pol = cli.build_policy(a)
    assert pol.network.blocks_all


def test_flags_layer_on_policy_file(tmp_path):
    f = tmp_path / "p.json"
    f.write_text('{"files": {"deny": ["/etc/"]}}')
    pol = cli.build_policy(parse("x.py", "-p", str(f), "--allow-write", "/tmp/w/", "--block-exec"))
    assert pol.files.default == "deny" and pol.files.deny == ["/etc/"]
    assert pol.files.allow == ["/tmp/w/"] and pol.exec.default == "deny"


def test_allow_net_implies_default_deny_with_ports():
    pol = cli.build_policy(parse("x.py", "--allow-net", "10.0.0.0/8", "--allow-port", "443"))
    assert pol.network.default == "deny" and not pol.network.blocks_all and pol.network.ports == [443]


def test_bad_flag_values_rejected():
    with pytest.raises(PolicyError):
        cli.build_policy(parse("x.py", "--allow-net", "not-an-ip"))
    with pytest.raises(PolicyError):
        cli.build_policy(parse("x.py", "--allow-write", "relative"))


def test_script_args_split_on_double_dash(tmp_path, capsys):
    s = tmp_path / "t.py"; s.write_text("")
    rc = cli.main(["run", str(s), "--dry-run", "--block-network", "--", "--not-ours", "a"])
    out = capsys.readouterr().out
    assert rc == 0 and "--not-ours a" in out and "sockets blocked entirely" in out


def test_resolve_command(tmp_path):
    s = tmp_path / "t.py"; s.write_text("")
    cmd = cli.resolve_command(str(s), ["a"])
    assert cmd[1:] == [str(s), "a"]
    with pytest.raises(FileNotFoundError):
        cli.resolve_command(str(tmp_path / "nope.py"), [])


def test_refuses_root_without_user(monkeypatch):
    import types
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.delenv("SUDO_USER", raising=False)
    with pytest.raises(PolicyError):
        cli.resolve_user(types.SimpleNamespace(as_root=False, user=None))
    assert cli.resolve_user(types.SimpleNamespace(as_root=True, user=None))[2] == "root"


def test_unknown_command(capsys):
    assert cli.main(["bogus"]) == 2


def test_cli_uses_context_manager_for_jsonl_logging(tmp_path, monkeypatch):
    import json
    import sys
    import types

    from kernelguard.events import Event, OP

    target = tmp_path / "target.py"
    target.write_text("print('hello')")

    log_file = tmp_path / "events.jsonl"

    class TrackingLogger(cli.JsonlLogger):
        instance = None

        def __init__(self, path):
            super().__init__(path)
            TrackingLogger.instance = self

    class FakeGuard:
        def __init__(self, policy, **kwargs):
            self.on_event = kwargs["on_event"]

        def load(self):
            pass

        def run(self, cmd, uid, gid):
            self.on_event(Event(
                ts=1.0,
                pid=123,
                tgid=123,
                comm="python3",
                op=OP["OP_EXECVE"],
                blocked=False,
                reason=0,
                target="/usr/bin/python3"
            ))
            return 0

        def cleanup(self):
            pass

    controller = types.ModuleType("kernelguard.controller")
    controller.Guard = FakeGuard
    controller.GuardError = RuntimeError

    monkeypatch.setitem(sys.modules, "kernelguard.controller", controller)
    monkeypatch.setattr(cli, "JsonlLogger", TrackingLogger)
    monkeypatch.setattr(
        cli, "resolve_user",
        lambda args: (None, None, "test-user")
    )

    result = cli.cmd_run(
        [
            str(target),
            "--monitor",
            "--quiet",
            "--log",
            str(log_file)
        ],
        []
    )

    assert result == 0
    assert TrackingLogger.instance._f.closed

    payload = json.loads(log_file.read_text(encoding="utf-8"))
    assert payload["pid"] == 123
    assert payload["state"] == "allowed"
