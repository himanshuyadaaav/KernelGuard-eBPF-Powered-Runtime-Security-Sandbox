import os
from kernelguard import cgroup as cg


def fake_root(tmp_path):
    (tmp_path / "cgroup.controllers").write_text("cpu memory")
    return tmp_path


def test_available(tmp_path):
    assert not cg.available(tmp_path)
    assert cg.available(fake_root(tmp_path))


def test_create_add_cleanup(tmp_path, monkeypatch):
    root = fake_root(tmp_path)
    monkeypatch.setattr(cg, "_own_cgroup", lambda r: r)
    sb = cg.SandboxCgroup(root)
    cid = sb.create()
    assert sb.path.is_dir() and cid == sb.path.stat().st_ino
    sb.add_pid(1234)
    assert sb.pids() == [1234]
    (sb.path / "cgroup.procs").unlink()              # real cgroupfs drops its pseudo-files on rmdir
    p = sb.path
    sb.cleanup()
    assert not p.exists() and sb.path is None
    sb.cleanup()                                     # idempotent


def test_remove_stale(tmp_path, monkeypatch):
    root = fake_root(tmp_path)
    monkeypatch.setattr(cg, "_own_cgroup", lambda r: r)
    dead = root / f"{cg.PREFIX}999999999-abc"
    live = root / f"{cg.PREFIX}{os.getpid()}-abc"
    dead.mkdir(); live.mkdir()
    removed = cg.remove_stale(root)
    assert removed == [dead] and live.exists()
