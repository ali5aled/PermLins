from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from permlens.authorization import observe, operations
from permlens.models import Identity, Node, State
from permlens.permissions import applicable, decode

ACTOR = Identity(10, 20, 1, 2, supplementary=(3,))
ST = SimpleNamespace(st_uid=20, st_gid=3, st_dev=1, st_ino=55, st_ctime_ns=0)


def item(kind="regular_file"):
    return Node("/lab/a", 1, kind, ST, 5, 4, "a", None)


def system():
    check = Mock(side_effect=[True, False, True])
    return SimpleNamespace(
        access=check, stat=Mock(return_value=ST), supports_effective_ids={check},
        supports_follow_symlinks={check}, supports_dir_fd={check}
    )


def test_precedence():
    with pytest.raises(ValueError):
        decode("0644")
    assert applicable(20, 3, ACTOR) == "owner"
    assert applicable(10, 2, ACTOR) == "group"
    assert applicable(10, 3, ACTOR) == "group"
    assert applicable(10, 1, ACTOR) == "other"
    assert decode(0o077)[applicable(20, 3, ACTOR)] == 0


def test_access():
    api = system()
    checked = observe(item(), ACTOR, api)
    assert checked["write"].state == State.DENIED
    assert checked["read"].state == State.ALLOWED
    for call in api.access.call_args_list:
        assert call.kwargs == dict(dir_fd=4, effective_ids=True, follow_symlinks=False)
    assert observe(item("symlink"), ACTOR, api)["read"].state == State.NA
    assert observe(item(), Identity(1, 2, 3, 4, fsuid=0), api)["read"].state == State.UNKNOWN
    api.supports_effective_ids = set()
    assert observe(item(), ACTOR, api)["read"].state == State.UNKNOWN
    api = system()
    api.access.side_effect = NotImplementedError
    assert observe(item(), ACTOR, api)["write"].state == State.UNKNOWN
    api = system()
    api.stat.return_value = SimpleNamespace(st_dev=2, st_ino=55, st_ctime_ns=0)
    assert observe(item(), ACTOR, api)["read"].state == State.UNKNOWN


def test_operations():
    checked = observe(item(), ACTOR, system())
    result = operations(item(), ACTOR, checked, set(), {}, None)
    assert result["modify_contents"].state == State.DENIED
    assert result["change_mode"].state == State.CONDITIONAL
    assert result["change_owner"].state == State.UNKNOWN
    yes = checked["read"]
    parent = (99, 0o1777, yes, yes)
    actor = Identity(1, 1, 3, 3)
    result = operations(item("directory"), actor, checked, set(), {"append_only": True}, parent)
    assert result["create"].state == State.DENIED
    assert "CAP_FOWNER" in result["remove_entry"].reason
    assert result["traverse"].state == State.ALLOWED
    unknown = observe(item(), Identity(1, 2, 3, 4, fsuid=0), system())
    assert operations(item(), actor, unknown, set(), {}, None)["modify_contents"].state == State.UNKNOWN
    assert operations(item(), ACTOR, checked, {"ro"}, {}, None)["change_mode"].state == State.DENIED
