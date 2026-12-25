"""Pure discretionary access calculations. Bits use the POSIX r=4,w=2,x=1 convention."""

import stat

from .models import Identity


def decode(mode: int) -> dict[str, int]:
    if type(mode) is not int or mode < 0:
        raise ValueError("mode must be a nonnegative integer")
    return {"owner": mode >> 6 & 7, "group": mode >> 3 & 7, "other": mode & 7}


def applicable(uid: int, gid: int, actor: Identity) -> str:
    if actor.subject == uid:
        return "owner"
    return "group" if gid in actor.groups else "other"


def special(mode: int) -> dict[str, bool]:
    return {
        "suid": bool(mode & stat.S_ISUID),
        "sgid": bool(mode & stat.S_ISGID),
        "sticky": bool(mode & stat.S_ISVTX),
    }


def meanings(mode: int, kind: str, flags: set[str]) -> list[str]:
    bits = special(mode)
    reasons = []
    if kind == "directory":
        if bits["sgid"]:
            reasons.append("New children ordinarily inherit the directory group.")
        if bits["sticky"]:
            reasons.append("Removing or replacing entries can require ownership or CAP_FOWNER.")
        if bits["suid"]:
            reasons.append("Directory setuid has no ordinary Linux set-ID execution effect.")
    elif kind == "regular_file":
        if bits["suid"] or bits["sgid"]:
            reasons.append("On eligible execution setuid can select the file owner and setgid "
                           "with group execute can select the file group. Execution is untested.")
            if flags & {"nosuid", "noexec"}:
                reasons.append("Mount restrictions limit set-ID execution.")
        if bits["sticky"]:
            reasons.append("Sticky on a regular file has no ordinary Linux directory effect.")
    return reasons
