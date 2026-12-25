import errno
import stat
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from permlens import filesystem as fs
from permlens.config import Scope
from permlens.models import Node


@pytest.fixture
def walk(monkeypatch):
    tree = {0: ["lab"], 1: ["a", "loop", "other", "gone"], 2: ["leaf"]}
    ids = dict(lab=1, a=2, loop=3, other=4, leaf=5)
    opened = []

    def opening(name, flags, dir_fd=None):
        assert flags & 8
        if name == "gone":
            raise FileNotFoundError(errno.ENOENT, "vanished")
        if name == "/":
            return 0
        if name == ".":
            opened.append(dir_fd)
            return dir_fd
        assert name in tree[dir_fd]
        return ids[name]

    def info(fd):
        mode = stat.S_IFDIR if fd in tree else stat.S_IFLNK if fd == 3 else stat.S_IFREG
        return SimpleNamespace(st_mode=mode, st_uid=1, st_gid=2)

    fake = SimpleNamespace(
        O_PATH=1, O_DIRECTORY=2, O_RDONLY=0, O_NOFOLLOW=8, open=opening, fstat=info,
        close=lambda fd: None,
        scandir=lambda fd: nullcontext([SimpleNamespace(name=n) for n in tree[fd]]),
    )
    monkeypatch.setattr(fs, "os", fake)
    monkeypatch.setattr(fs, "proc", lambda key: "")
    monkeypatch.setattr(fs, "mount_id", lambda fd: 99 if fd == 4 else 42)

    def run(**kw):
        return list(fs.scan(Scope(("/lab",), **kw), clock=lambda: 0))

    return run, opened


@pytest.mark.parametrize("depth,expected", [(0, [0]), (1, [0, 1, 1]), (2, [0, 1, 2, 1])])
def test_depth(walk, depth, expected):
    run, opened = walk
    records = run(depth=depth)
    assert [n.depth for n in records if isinstance(n, Node)] == expected
    assert records[0].path == "/lab"
    assert 3 not in opened
    if depth:
        assert [n.code for n in records if not isinstance(n, Node)] == ["mount", "filesystem"]


def test_stop(walk):
    run, _ = walk
    assert run(limit=1)[1].code == "budget"
    assert run(exclude=("/lab/a",))[1].code == "excluded"
    assert run(owner=5)[1].code == "filtered"
    with patch.object(fs, "mount_id", return_value=None):
        assert run()[1].code == "mount"
    assert len(run(depth=0)) == 1
