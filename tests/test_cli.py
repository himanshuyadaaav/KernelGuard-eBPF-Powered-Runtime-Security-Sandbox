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
