import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from permlens import identity
from permlens.config import Scope
from permlens.filesystem import Budget, mounts
from permlens.models import Identity


def test_nss(monkeypatch):
    user = SimpleNamespace(pw_uid=1, pw_gid=9, pw_name="lee", pw_dir="/home/lee",
                           pw_shell="/bin/sh", pw_passwd="ignored")
    group = SimpleNamespace(gr_gid=9, gr_name="lab", gr_mem=["sam"])
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(
        getpwall=lambda: [user], getpwuid=Mock(side_effect=KeyError)))
    monkeypatch.setitem(sys.modules, "grp", SimpleNamespace(
        getgrall=lambda: [group], getgrgid=Mock(side_effect=KeyError)))
    actor = Identity(1, 1, 2, 2, supplementary=(9,))
    identity.resolve.cache_clear()
    try:
        assert identity.resolve(1) is None and identity.resolve(9, True) is None
        assert identity.accounts(actor, True) == [
            dict(name="lab", gid=9, explicit=["sam"], primary=["lee"], applies=True)
        ]
        assert "ignored" not in str(identity.accounts(actor, False))
    finally:
        identity.resolve.cache_clear()


def test_mounts():
    table = mounts("garbage\n9 1 8:1 / /path rw,nosuid,nodev - ext4 /dev/a ro,noexec,secret")
    assert table[9].options == ("nodev", "nosuid", "rw")
    assert table[9].super_options == ("noexec", "ro")


def test_deadline():
    budget = Budget(Scope(("/lab",)), lambda: 1, 1)
    assert budget.check("/lab", 0).code == "budget"
    assert budget.stopped
    with pytest.raises(ValueError):
        Scope(("/lab",), exclude=("/",))
