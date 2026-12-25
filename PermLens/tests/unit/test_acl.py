import struct

import pytest

from permlens import acl, extensions
from permlens.models import Identity, Node

NONE = 0xFFFFFFFF
BASE = [(1, 7, NONE), (2, 7, 12), (4, 1, NONE), (8, 6, 5), (16, 5, NONE), (32, 2, NONE)]


def encode(items):
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *i) for i in items)


@pytest.mark.parametrize("user,groups,want", [
    (10, (), 7), (12, (), 5), (11, (5,), 4), (11, (3, 5), 5), (11, (), 2),
    (11, (3,), 1)
])
def test_acl(user, groups, want):
    ident = Identity(user, user, 99, 99, supplementary=groups)
    assert acl.evaluate(acl.parse(encode(BASE)), 10, 3, ident)[1] == want


@pytest.mark.parametrize("raw", [
    b"", b"abc", encode([]), encode(BASE[1:]), encode(BASE[:-2] + BASE[-1:]),
    encode(BASE + BASE), encode([(1, 9, NONE)]), encode([(1, 0, 3)])
])
def test_reject(raw):
    with pytest.raises(ValueError):
        acl.parse(raw)


def test_unsupported(monkeypatch):
    node = Node("/x", 0, "directory", None, 1, 2, "x", None)
    actor = Identity(1, 1, 2, 2)
    monkeypatch.setattr(extensions, "attributes", lambda fd: {"immutable": None})
    monkeypatch.setattr(extensions.os, "getxattr", lambda *args: b"bad", raising=False)
    result = extensions.collect(node, actor, True)
    assert result.acl_result is None
    assert "malformed" in result.status["system.posix_acl_default"]
