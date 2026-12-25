"""Process credentials and NSS account projections."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from .models import Identity


def proc(path: str) -> str | None:
    try:
        return Path("/proc/self/" + path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


@lru_cache(maxsize=4096)
def resolve(number: int, group: bool = False) -> str | None:
    try:
        if group:
            import grp

            return grp.getgrgid(number).gr_name
        import pwd

        return pwd.getpwuid(number).pw_name
    except (OSError, KeyError, OverflowError):
        return None


def fields(status: str) -> dict[str, str]:
    return {k: v.strip() for line in status.splitlines() for k, _, v in [line.partition(":")]}


def snapshot(system: Any = os) -> Identity:
    uid, euid = system.getuid(), system.geteuid()
    gid, egid = system.getgid(), system.getegid()
    groups = tuple(sorted(set(system.getgroups())))
    status = fields(proc("status") or "")

    def filesystem(key: str, real: int, effective: int) -> int | None:
        parts = status.get(key, "").split()
        if len(parts) == 4 and all(p.isdecimal() for p in parts):
            if tuple(map(int, parts[:2])) == (real, effective):
                return int(parts[3])
        return None

    try:
        caps = int(status.get("CapEff", ""), 16)
    except ValueError:
        caps = None
    return Identity(
        uid, euid, gid, egid,
        system.getresuid()[2] if hasattr(system, "getresuid") else None,
        system.getresgid()[2] if hasattr(system, "getresgid") else None,
        filesystem("Uid", uid, euid), filesystem("Gid", gid, egid),
        groups, resolve(euid), resolve(egid, True),
        tuple(resolve(n, True) for n in groups), caps, proc("attr/current"),
    )


def accounts(identity: Identity, groups: bool) -> list[dict[str, object]]:
    import grp
    import pwd

    users = sorted(pwd.getpwall(), key=lambda u: (u.pw_uid, u.pw_name))
    if not groups:
        return [
            dict(username=u.pw_name, uid=u.pw_uid, primary_gid=u.pw_gid,
                 home=u.pw_dir, shell=u.pw_shell)
            for u in users
        ]
    primary: dict[int, list[str]] = {}
    for u in users:
        primary.setdefault(u.pw_gid, []).append(u.pw_name)
    return [
        dict(name=g.gr_name, gid=g.gr_gid, explicit=sorted(g.gr_mem),
             primary=sorted(primary.get(g.gr_gid, [])), applies=g.gr_gid in identity.groups)
        for g in sorted(grp.getgrall(), key=lambda g: (g.gr_gid, g.gr_name))
    ]
