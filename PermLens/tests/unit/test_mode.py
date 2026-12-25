import stat

from permlens.permissions import decode, meanings, special


def test_exhaustive():
    for mode in range(4096):
        s, u, g, o = map(int, f"{mode:04o}")
        assert decode(mode) == dict(owner=u, group=g, other=o)
        assert special(mode) == dict(suid=s >= 4, sgid=s in (2, 3, 6, 7), sticky=s % 2 == 1)
        assert len(stat.filemode(mode)) == 10


def test_explanations():
    assert len(meanings(0o7777, "directory", set())) == 3
    assert len(meanings(0o7777, "regular_file", {"nosuid"})) == 3
    assert not meanings(0, "socket", set())
