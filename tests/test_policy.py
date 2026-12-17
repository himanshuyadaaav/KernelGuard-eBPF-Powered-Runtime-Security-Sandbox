import pytest
from kernelguard import policy as P


def test_defaults_allow_everything():
    pol = P.from_dict({})
    assert pol.network.default == "allow" and not pol.relative_denied
    assert pol.block_io_uring


def test_full_policy_roundtrip():
    pol = P.from_dict({
        "network": {"default": "deny", "allow": ["10.0.0.0/8", "::1"], "ports": [443]},
        "files": {"default": "deny", "allow": ["/tmp/w/"], "deny": ["/etc/"]},
        "exec": {"deny": ["/bin/sh"]},
    })
    assert pol.relative_denied                      # derived because path rules exist
    d = pol.to_dict()
    assert P.from_dict(d).to_dict() == d


@pytest.mark.parametrize("bad", [
    {"netwrok": {}},                                  # typo'd section must not be ignored
    {"network": {"default": "maybe"}},
    {"network": {"allow": ["999.1.1.1"]}},
    {"network": {"ports": [0]}},
    {"files": {"allow": ["relative/path"]}},
    {"files": {"deny": ["/etc/../tmp"]}},
    {"files": {"allow": ["/" + "a" * 300]}},
    {"files": {"alow": []}},
    {"version": 2},
    {"relative_paths": "sometimes"},
])
def test_rejects_invalid(bad):
    with pytest.raises(P.PolicyError):
        P.from_dict(bad)


def test_v4_mapped_network_normalised():
    n = P.parse_network("::ffff:10.0.0.0/104")
    assert str(n) == "10.0.0.0/8"


def test_path_rule_entries():
    assert P.path_rule_entries("/tmp/work/") == [(b"/tmp/work/", False)]
    assert P.path_rule_entries("/etc/passwd") == [(b"/etc/passwd/", False), (b"/etc/passwd", True)]
    assert P.path_rule_entries("/") == [(b"/", False)]
    assert P.path_rule_entries("/a//b/./c/") == [(b"/a/b/c/", False)]


def test_blocks_all_semantics():
    assert P.from_dict({"network": {"default": "deny"}}).network.blocks_all
    assert not P.from_dict({"network": {"default": "deny", "allow": ["10.0.0.1"]}}).network.blocks_all
    assert not P.from_dict({}).network.blocks_all


def test_relative_override():
    assert not P.from_dict({"files": {"default": "deny"}, "relative_paths": "allow"}).relative_denied
    assert P.from_dict({"relative_paths": "deny"}).relative_denied


def test_load_errors(tmp_path):
    f = tmp_path / "p.json"
    f.write_text("{not json")
    with pytest.raises(P.PolicyError):
        P.load(f)
    with pytest.raises(P.PolicyError):
        P.load(tmp_path / "missing.json")


def test_shipped_policies_valid():
    import pathlib
    for p in pathlib.Path(__file__).parent.parent.glob("policies/*.json"):
        P.load(p)
