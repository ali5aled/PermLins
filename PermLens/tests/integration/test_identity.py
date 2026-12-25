import os
import sys

import pytest

from permlens.identity import snapshot


@pytest.mark.skipif(sys.platform != "linux", reason="requires Linux process credentials")
def test_identity():
    actor = snapshot()
    assert (actor.uid, actor.euid, actor.saved_uid) == os.getresuid()
    assert (actor.gid, actor.egid, actor.saved_gid) == os.getresgid()
    assert set(actor.supplementary) == set(os.getgroups())
