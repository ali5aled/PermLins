"""Point-in-time access observations and conservative operation prerequisites."""

from __future__ import annotations

import os
from typing import Any

from .models import Decision, Identity, Node, State

CHECKS = {"read": os.R_OK, "write": os.W_OK, "execute": os.X_OK}
CAVEAT = ("Point-in-time check. Policy, path and object state may change.",)


def observe(node: Node, actor: Identity, system: Any = os) -> dict[str, Decision]:
    def unavailable(reason: str, state: State = State.UNKNOWN) -> dict[str, Decision]:
        return {key: Decision(state, "none", (), reason, (reason,)) for key in CHECKS}

    if node.kind == "symlink":
        return unavailable("Link target intentionally excluded.", State.NA)
    if actor.subject != actor.euid or actor.fsgid not in (None, actor.egid):
        return unavailable("Filesystem and effective credentials differ.")
    if any(system.access not in support for support in (
        system.supports_effective_ids, system.supports_follow_symlinks, system.supports_dir_fd
    )):
        return unavailable("No compatible effective-ID no-follow check.")
    try:
        result = {}
        for action, flag in CHECKS.items():
            ok = system.access(node.name, flag, dir_fd=node.parent,
                               effective_ids=True, follow_symlinks=False)
            result[action] = Decision(
                State.ALLOWED if ok else State.DENIED, "os.access",
                (f"effective_ids=True, follow_symlinks=False, {flag=}",),
                "Access check passed." if ok else "Check returned false. Cause unavailable.",
                CAVEAT,
            )
        after = system.stat(node.name, dir_fd=node.parent, follow_symlinks=False)
        before = node.info
        if (after.st_dev, after.st_ino, after.st_ctime_ns) != (
            before.st_dev, before.st_ino, before.st_ctime_ns
        ):
            return unavailable("Object changed during checks.")
        return result
    except (OSError, ValueError, NotImplementedError, TypeError) as exc:
        return unavailable(f"Access check unavailable ({type(exc).__name__}).")


def operations(node: Node, actor: Identity, access: dict[str, Decision],
               flags: set[str], attributes: dict[str, bool | None],
               parent: tuple[int, int, Decision, Decision] | None) -> dict[str, Decision]:
    st = node.info
    owned = actor.subject == st.st_uid
    evidence = (f"subject={actor.subject}, owner={st.st_uid}, owner_match={owned}",
                f"CapEff={actor.capabilities}, mount={sorted(flags)}, flags={attributes}")
    caveats = ("No mutation attempted. Capability scope, policy and other paths may matter.",)
    output: dict[str, Decision] = {}

    def assess(key: str, reason: str, prerequisites: tuple[Decision, ...] = (),
               state: State = State.CONDITIONAL, local: bool = True) -> None:
        if any(p.state == State.DENIED for p in prerequisites):
            state = State.DENIED
        elif any(p.state != State.ALLOWED for p in prerequisites):
            state = State.UNKNOWN
        if local and ("ro" in flags or attributes.get("immutable") is True):
            state = State.DENIED
            reason += " Read-only mount or immutable attribute observed."
        elif local and attributes.get("append_only") is True:
            reason += " Append-only restrictions may block this operation."
        output[key] = Decision(state, "prerequisites", evidence + tuple(
            p.state.value for p in prerequisites
        ), reason, caveats)

    if node.kind == "directory":
        output["list_entries"] = access["read"]
        output["traverse"] = access["execute"]
        assess("known_child", "Search required. Child permissions are separate.",
               (access["execute"],), local=False)
        for action in ("modify_entries", "create", "remove_child", "rename_child"):
            assess(action, "Needs write and search. Child, destination and sticky rules may apply.",
                   (access["write"], access["execute"]))
    if node.kind == "regular_file":
        assess("modify_contents", "Requires write access and compatible open flags.",
               (access["write"],))
    if node.kind != "symlink":
        owner_state = State.CONDITIONAL if owned else State.UNKNOWN
        for action in ("change_mode", "change_acl"):
            assess(action, "Ordinarily requires ownership or applicable CAP_FOWNER.",
                   state=owner_state)
        assess("change_owner", "Transferring UID ordinarily requires applicable CAP_CHOWN.",
               state=State.UNKNOWN)
        assess("change_group", f"Owner ordinarily limited to groups {actor.groups}, "
               "unless CAP_CHOWN applies.", state=owner_state)
        assess("change_attributes", "Attribute-specific capability and filesystem rules apply.",
               state=State.UNKNOWN, local=False)
    for key in ("remove_entry", "rename_entry"):
        if parent is None:
            assess(key, "Parent outside evaluated directory scope.", state=State.UNKNOWN,
                   local=False)
        else:
            uid, mode, write, search = parent
            sticky = bool(mode & 0o1000)
            reason = (f"Parent write and search required. Parent UID={uid}, sticky={sticky}. "
                      "Destination and filesystem restrictions may apply.")
            if sticky and not owned and uid != actor.subject:
                reason += " Neither ownership condition met. CAP_FOWNER may matter."
            assess(key, reason, (write, search))
    return output
