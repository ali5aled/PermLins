"""Build a versioned wire projection and render it without trusting terminal data."""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Iterable
from dataclasses import asdict
from typing import Any, TextIO

from .authorization import observe, operations
from .extensions import collect
from .identity import resolve
from .models import Decision, Identity, Issue, Node
from .permissions import applicable, decode, meanings, special

Record = dict[str, Any]
Parent = tuple[int, int, Decision, Decision]


def bits(value: int) -> dict[str, bool]:
    return {"read": bool(value & 4), "write": bool(value & 2), "execute": bool(value & 1)}


def records(events: Iterable[Node | Issue], actor: Identity, extended: bool) -> Iterable[Record]:
    parents: dict[int, Parent] = {}
    for event in events:
        if isinstance(event, Issue):
            parents.pop(event.depth, None)
            yield {"record": "issue", **asdict(event)}
            continue
        n = event
        st = n.info
        mode = st.st_mode
        classes = decode(mode)
        selected = applicable(st.st_uid, st.st_gid, actor)
        flags = set(n.mount.options + n.mount.super_options) if n.mount else set()
        extra = collect(n, actor, extended)
        access = observe(n, actor)
        ops = operations(n, actor, access, flags, extra.attributes, parents.get(n.depth - 1))
        if n.kind == "directory":
            parents[n.depth] = (st.st_uid, mode, access["write"], access["execute"])
        link = n.kind == "symlink"
        reasons = {
            "owner": "Filesystem subject matches the owner UID.",
            "group": "Non-owner with matching filesystem or supplementary group.",
            "other": "Neither owner UID nor applicable group matches.",
        }
        limitations = ["Checks do not guarantee future operations."]
        if not n.mount:
            limitations.append("Mount restrictions unknown.")
        if link:
            limitations.append("Link metadata only. Target excluded.")
        if "noexec" in flags and n.kind == "regular_file":
            limitations.append("Mount restricts direct execution.")
        if "nodev" in flags and n.kind.endswith("_device"):
            limitations.append("Mount restricts device interpretation.")
        if not extended:
            limitations.append("Optional ACL, attribute and label collection disabled.")
        if extra.acl_result:
            change = extra.acl_result[1] != classes[selected]
            limitations.append(f"ACL per-bit result differs from basic class: {change}.")
        yield {
            "record": "object", "path": n.path, "depth": n.depth, "kind": n.kind,
            "metadata_status": "observed", "uid": st.st_uid, "owner": resolve(st.st_uid),
            "gid": st.st_gid, "group": resolve(st.st_gid, True),
            "mode": mode, "symbolic": stat.filemode(mode), "octal": f"{stat.S_IMODE(mode):04o}",
            "device": st.st_dev, "inode": st.st_ino, "links": st.st_nlink, "size": st.st_size,
            "atime_ns": st.st_atime_ns, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns,
            "mount": asdict(n.mount) if n.mount else None,
            "special": special(mode), "special_meaning": meanings(mode, n.kind, flags),
            "classes": {key: bits(value) for key, value in classes.items()},
            "basic_class": None if link else selected,
            "basic_reason": "Target excluded." if link else reasons[selected],
            "basic": None if link else bits(classes[selected]),
            "extended": asdict(extra),
            "access": {k: asdict(v) for k, v in access.items()},
            "operations": {k: asdict(v) for k, v in ops.items()},
            "limitations": limitations,
        }


def safe(value: object) -> str:
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def human(row: Record, verbose: bool) -> str:
    if row.get("record") != "object":
        return json.dumps(row, ensure_ascii=True, indent=2)
    lines = [
        f"{safe(row['path'])}  [{row['kind']}]",
        f"  Owner {safe(row['owner'])} ({row['uid']})  Group {safe(row['group'])} ({row['gid']})",
        f"  {row['symbolic']}  {row['octal']}  class={row['basic_class']}",
        f"  {row['basic_reason']}  {row['basic']}",
        f"  Special {row['special']}  {row['special_meaning']}",
        f"  Mount {safe(row['mount'])}",
    ]
    for label in ("access", "operations"):
        lines.append(label.upper())
        for key, decision in row[label].items():
            lines.append(f"  {key}: {decision['state'].value} ({decision['method']}) "
                         + safe(decision["reason"]))
            if verbose:
                lines.append("    " + safe((decision["evidence"], decision["limitations"])))
    if verbose or "collection" not in row["extended"]["status"]:
        lines.append("  Extended " + json.dumps(row["extended"]))
    lines.extend("  " + safe(note) for note in row["limitations"])
    if verbose:
        lines.append("  Metadata " + json.dumps({k: row[k] for k in (
            "size", "links", "inode", "device", "atime_ns", "mtime_ns", "ctime_ns"
        )}))
    return "\n".join(lines)


def emit(header: Record, rows: Iterable[Record], fmt: str, verbose: bool = False,
         progress: bool = False, color: bool = False, out: TextIO | None = None) -> int:
    stream = sys.stdout if out is None else out
    stats = dict(objects=0, accounts=0, skipped=0, errors=0, interrupted=False)
    code = 0
    first = True
    if fmt == "json":
        stream.write(json.dumps(header)[:-1] + ', "records":[')
    elif fmt == "ndjson":
        print(json.dumps({"record": "header", **header}), file=stream, flush=True)
    else:
        title = "PermLens | " + header["command"]
        if color and stream.isatty() and "NO_COLOR" not in os.environ:
            title = "\033[36m" + title + "\033[0m"
        print(title, json.dumps(header, indent=2), sep="\n", file=stream)

    def send(row: Record) -> None:
        nonlocal first
        if fmt == "json":
            stream.write(("" if first else ",") + json.dumps(row))
            first = False
        elif fmt == "ndjson":
            print(json.dumps(row), file=stream, flush=True)
        else:
            print(human(row, verbose), file=stream)

    try:
        for row in rows:
            if row["record"] == "issue":
                if row["code"] in ("excluded", "filtered"):
                    stats["skipped"] += 1
                else:
                    stats["errors"] += 1
                    code = 1
            elif row["record"] == "object":
                stats["objects"] += 1
                if progress and stats["objects"] % 100 == 0:
                    print(f"{stats['objects']} objects", file=sys.stderr)
            else:
                stats["accounts"] += 1
            send(row)
    except KeyboardInterrupt:
        stats["interrupted"] = True
        code = 130
    except OSError as exc:
        if isinstance(exc, BrokenPipeError):
            raise
        stats["errors"] += 1
        send({"record": "issue", **asdict(Issue("", 0, "provider", str(exc), exc.errno))})
        code = 1
    if fmt == "json":
        print('], "summary":' + json.dumps(stats) + "}", file=stream)
    else:
        send({"record": "summary", **stats})
    return code
