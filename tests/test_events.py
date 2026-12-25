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


def test_jsonl_logger_writes_valid_json_lines(tmp_path):
    import json

    log_file = tmp_path / "events.jsonl"

    event = E.Event(
        ts=1.0,
        pid=123,
        tgid=123,
        comm="python3",
        op=E.OP["OP_EXECVE"],
        blocked=False,
        reason=3,
        target="/usr/bin/curl",
    )

    logger = E.JsonlLogger(str(log_file))
    try:
        logger.write(event)
    finally:
        logger.close()

    records = log_file.read_text().splitlines()

    assert len(records) == 1

    payload = json.loads(records[0])
    assert payload["pid"] == 123
    assert payload["state"] == "WOULD-BLOCK"


def test_jsonl_logger_appends_records_across_sessions(tmp_path):
    import json

    log_file = tmp_path / "events.jsonl"

    events = [
        E.Event(
            ts=1.0,
            pid=101,
            tgid=101,
            comm="python3",
            op=E.OP["OP_EXECVE"],
            blocked=False,
            reason=3,
            target="/usr/bin/curl",
        ),
        E.Event(
            ts=2.0,
            pid=202,
            tgid=202,
            comm="python3",
            op=E.OP["OP_CONNECT"],
            blocked=False,
            reason=4,
            target="1.2.3.4:443",
        ),
    ]

    for event in events:
        logger = E.JsonlLogger(str(log_file))
        try:
            logger.write(event)
        finally:
            logger.close()

    records = [
        json.loads(line)
        for line in log_file.read_text().splitlines()
    ]

    assert len(records) == 2
    assert [record["pid"] for record in records] == [101, 202]
    assert all(record["state"] == "WOULD-BLOCK" for record in records)


def test_jsonl_logger_context_manager_closes_file(tmp_path):
    import json

    log_file = tmp_path / "context-events.jsonl"

    event = E.Event(
        ts=3.0,
        pid=303,
        tgid=303,
        comm="python3",
        op=E.OP["OP_EXECVE"],
        blocked=False,
        reason=0,
        target="/usr/bin/python3",
    )

    with E.JsonlLogger(str(log_file)) as logger:
        logger.write(event)

    assert logger._f.closed

    payload = json.loads(log_file.read_text())
    assert payload["pid"] == 303
    assert payload["target"] == "/usr/bin/python3"
    assert payload["state"] == "allowed"


def test_jsonl_logger_closes_file_when_exception_occurs(tmp_path):
    import json
    import pytest

    log_file = tmp_path / "error-events.jsonl"

    event = E.Event(
        ts=4.0,
        pid=404,
        tgid=404,
        comm="python3",
        op=E.OP["OP_EXECVE"],
        blocked=False,
        reason=0,
        target="/usr/bin/python3",
    )

    logger = None

    with pytest.raises(RuntimeError, match="simulated processing failure"):
        with E.JsonlLogger(str(log_file)) as active_logger:
            logger = active_logger
            active_logger.write(event)
            raise RuntimeError("simulated processing failure")

    assert logger is not None
    assert logger._f.closed

    payload = json.loads(log_file.read_text())
    assert payload["pid"] == 404
    assert payload["state"] == "allowed"


def test_jsonl_logger_preserves_special_characters(tmp_path):
    import json

    log_file = tmp_path / "special-events.jsonl"

    event = E.Event(
        ts=5.0,
        pid=505,
        tgid=505,
        comm="python\nworker",
        op=E.OP["OP_OPEN"],
        blocked=False,
        reason=0,
        target='/tmp/报告 "draft".txt',
    )

    with E.JsonlLogger(str(log_file)) as logger:
        logger.write(event)

    lines = log_file.read_text(encoding="utf-8").splitlines()

    assert len(lines) == 1

    payload = json.loads(lines[0])

    assert payload["comm"] == "python\nworker"
    assert payload["target"] == '/tmp/报告 "draft".txt'
    assert payload["state"] == "allowed"


def test_event_json_serialization_preserves_unicode_characters():
    import json

    event = E.Event(
        ts=6.0,
        pid=606,
        tgid=606,
        comm="worker",
        op=E.OP["OP_OPEN"],
        blocked=False,
        reason=0,
        target="/tmp/रिपोर्ट.txt",
    )

    serialized = event.to_json()

    assert "रिपोर्ट" in serialized

    payload = json.loads(serialized)
    assert payload["target"] == "/tmp/रिपोर्ट.txt"
