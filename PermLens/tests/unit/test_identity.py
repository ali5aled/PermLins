from unittest.mock import Mock, patch

import pytest

from permlens.config import Scope
from permlens.identity import snapshot


@pytest.mark.parametrize("path", ["", "x", "/a/../b", "/x/", "//etc", "/x\0"])
def test_path(path):
    with pytest.raises(ValueError):
        Scope((path,))


def test_process():
    system = Mock()
    for name, result in dict(getuid=1, geteuid=2, getgid=3, getegid=4, getgroups=[5, 5],
                             getresuid=(1, 2, 6), getresgid=(3, 4, 7)).items():
        getattr(system, name).return_value = result
    status = "Uid: 1 2 6 8\nGid: 3 4 7 9\nCapEff: ff"
    with patch("permlens.identity.proc", side_effect=[status, None, "", None]), patch(
        "permlens.identity.resolve", return_value=None
    ):
        user = snapshot(system)
        assert (user.subject, user.groups, user.capabilities) == (8, (5, 9), 255)
        assert user.username is None and user.primary_group is None
        fallback = snapshot(system)
        assert (fallback.subject, fallback.groups) == (2, (4, 5))
        assert fallback.capabilities is None
