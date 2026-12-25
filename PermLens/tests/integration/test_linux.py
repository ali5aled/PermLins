"""Only run on native, verified tmpfs as a non-root user."""

import json
import os
import socket
import struct
import sys
import tempfile
from pathlib import Path

import pytest

from permlens.cli import main
from permlens.filesystem import mount_id, mounts
from permlens.identity import proc, snapshot

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="requires native Linux")


@pytest.fixture
def lab():
    if os.geteuid() == 0 or snapshot().capabilities:
        pytest.skip("requires non-root process without effective capabilities")
    base = "/dev/shm"
    if not os.path.isdir(base) or not os.access(base, os.W_OK | os.X_OK):
        pytest.skip("requires writable /dev/shm")
    fd = os.open(base, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        entry = mounts(proc("mountinfo") or "").get(mount_id(fd))
        if entry is None or entry.filesystem != "tmpfs":
            pytest.skip("native tmpfs not confirmed")
    finally:
        os.close(fd)
    with tempfile.TemporaryDirectory(dir=base) as temp:
        root = Path(temp) / "lab"
        root.mkdir()
        yield root


def run(capsys, lab, *args, code=0):
    assert main(["scan", "--path", str(lab), "--format", "json", *args]) == code
    return json.loads(capsys.readouterr().out)


def test_inventory(lab, capsys):
    sub = lab / "sub"
    sub.mkdir()
    sub.chmod(0o1777)
    (sub / "child").touch()
    (lab / ".hidden").touch()
    os.link(lab / ".hidden", lab / "second")
    (lab.parent / "outside").touch()
    (lab / "out").symlink_to(lab.parent)
    (lab / "cycle").symlink_to(lab)
    (lab / "broken").symlink_to("missing")
    os.mkfifo(lab / "fifo")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(lab / "sock"))
        rows = run(capsys, lab, "--recursive", "--max-depth", "2")["records"]
    by_name = {Path(r["path"]).name: r for r in rows}
    assert len(rows) == len(by_name) == 10
    assert by_name["sub"]["special"]["sticky"]
    assert by_name["child"]["depth"] == 2
    assert by_name["second"]["inode"] == by_name[".hidden"]["inode"]
    assert by_name["fifo"]["kind"] == "fifo" and by_name["sock"]["kind"] == "socket"
    for name in ("out", "broken", "cycle"):
        assert by_name[name]["access"]["read"]["state"] == "not_applicable"
    assert run(capsys, lab, "--max-depth", "0")["summary"]["objects"] == 1
    assert run(capsys, lab, "--max-objects", "2", code=1)["summary"]["objects"] == 2
    assert run(capsys, lab / "out" / "lab", code=1)["summary"]["errors"] == 1


@pytest.mark.parametrize("mode", [0, 0o400, 0o600, 0o700])
def test_mode(lab, mode, capsys):
    p = lab / "file"
    p.touch()
    p.chmod(mode)
    before = p.stat()
    obj = run(capsys, p)["records"][0]
    assert obj["basic_class"] == "owner" and obj["octal"] == f"{mode:04o}"
    for key, flag in [("read", os.R_OK), ("write", os.W_OK), ("execute", os.X_OK)]:
        actual = obj["access"][key]["state"]
        if actual != "unknown":
            assert actual == ("allowed" if os.access(p, flag) else "denied")
    assert before.st_ctime_ns == p.stat().st_ctime_ns


@pytest.mark.parametrize("mode", [0, 0o100, 0o400])
def test_denied(lab, capsys, mode):
    d = lab / "locked"
    d.mkdir()
    (d / "inside").touch()
    d.chmod(mode)
    try:
        report = run(capsys, lab, "--recursive", code=1)
        assert report["summary"]["errors"] >= 1
    finally:
        d.chmod(0o700)


def test_disappearance(lab, capsys, monkeypatch):
    from permlens import filesystem

    victim = lab / "victim"
    victim.touch()
    opening = os.open

    def race(path, *args, **kwargs):
        if path == "victim" and victim.exists():
            victim.unlink()
        return opening(path, *args, **kwargs)

    monkeypatch.setattr(filesystem.os, "open", race)
    assert run(capsys, lab, code=1)["records"][-1]["errno"] == 2


def test_cli(lab, capsys):
    assert main(["explain", "--path", str(lab)]) == 0
    assert "class=owner" in capsys.readouterr().out
    assert main(["inspect", "--path", str(lab), "--format", "ndjson"]) == 0
    assert [json.loads(x)["record"] for x in capsys.readouterr().out.splitlines()] == [
        "header", "object", "summary"
    ]


def test_acl(lab, capsys):
    file = lab / "acl"
    file.touch()
    no = 0xFFFFFFFF
    items = [(1, 6, no), (2, 7, 0), (4, 0, no), (16, 4, no), (32, 0, no)]
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in items)
    try:
        os.setxattr(file, "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"ACL fixture unsupported: {exc}")
    assert run(capsys, file, "--extended")["records"][0]["extended"]["acl_result"] == ["owner", 6]
