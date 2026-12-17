import ctypes
from types import SimpleNamespace as NS
from kernelguard import events as E


def mk(**kw):
    d = dict(ts=5_000_000_000, pid=10, tgid=10, op=E.OP["OP_CONNECT"], blocked=1, reason=4,
             family=2, port=443, addr=(ctypes.c_ubyte * 16)(1, 2, 3, 4), extra=0,
             comm=b"python3\0\0\0\0\0\0\0\0\0", path=b"")
    d.update(kw)
    return NS(**d)


def test_decode_ipv4_connect():
    ev = E.decode(mk())
    assert ev.target == "1.2.3.4:443" and ev.state == "BLOCKED" and ev.category == "net"
    assert ev.comm == "python3"


def test_decode_ipv6_and_mapped():
    raw = (ctypes.c_ubyte * 16)(*([0] * 15 + [1]))
    assert E.decode(mk(family=10, addr=raw)).target == "[::1]:443"
    mapped = (ctypes.c_ubyte * 16)(*([0] * 10 + [255, 255, 9, 9, 9, 9]))
    assert E.decode(mk(family=10, addr=mapped)).target == "9.9.9.9:443"


def test_decode_file_and_states():
    ev = E.decode(mk(op=E.OP["OP_OPEN"], path=b"/etc/passwd\0junk", blocked=0, reason=3))
    assert ev.target == "/etc/passwd" and ev.state == "WOULD-BLOCK"
    ok = E.decode(mk(op=E.OP["OP_OPEN"], path=b"/tmp/x", blocked=0, reason=0))
    assert ok.state == "allowed" and not ok.violation


def test_format_and_json():
    ev = E.decode(mk())
    assert "BLOCKED" in E.format_alert(ev) and "1.2.3.4:443" in E.format_alert(ev)
    assert "\033[" in E.format_alert(ev, color=True)
    import json
    j = json.loads(ev.to_json())
    assert j["syscall"] == "connect" and j["state"] == "BLOCKED"
