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


class Terminal:
    """Streaming text layout. Escape external data before adding trusted ANSI."""

    def __init__(self, enabled: bool, verbose: bool, command: str):
        self.enabled = enabled
        self.verbose = verbose
        self.compact = command == "scan" and not verbose

    def ink(self, code: str, value: object) -> str:
        text = safe(value)
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def state(self, value: str, label: str | None = None) -> str:
        colors = {"allowed": "1;32", "denied": "1;31", "conditional": "33",
                  "unknown": "1;35", "not_applicable": "90"}
        return self.ink(colors.get(value, "35"), label or value)

    def fields(self, data: Record, indent: str = "  ") -> list[str]:
        lines = []
        for key, value in data.items():
            label = self.ink("36", key.replace("_", " "))
            if isinstance(value, dict):
                lines.append(indent + label)
                lines.extend(self.fields(value, indent + "  "))
            elif isinstance(value, (list, tuple)) and value and isinstance(value[0], dict):
                lines.append(indent + label)
                for entry in value:
                    lines.append(indent + "  " + "  ".join(
                        f"{safe(k)}={safe(v)}" for k, v in entry.items()
                    ))
            else:
                if isinstance(value, (list, tuple)):
                    value = ", ".join(map(safe, value)) or "none"
                lines.append(f"{indent}{label}  {safe(value) if value is not None else 'unknown'}")
        return lines

    def header(self, header: Record) -> str:
        command = header["command"]
        lines = [self.ink("1;36", "PermLens") + "  " + self.ink("1", command.upper())
                 + "  " + safe(header.get("version", ""))]
        actor = header.get("identity")
        if actor:
            lines.append("  " + self.ink("1", actor["username"] or actor["euid"])
                         + f"  euid={actor['euid']}  egid={actor['egid']}"
                         + f"  groups={len(actor['applicable_groups'])}")
            if command == "identity" or self.verbose:
                lines.extend(self.fields(actor))
        if command == "doctor" or self.verbose:
            lines.extend(self.fields(header.get("environment", {})))
        scope = header.get("scope")
        if scope:
            lines.extend("  " + self.ink("36", "Scope") + "  " + safe(p) for p in scope["paths"])
            lines.append(f"  Depth {scope['depth']}  |  Limit {scope['limit']}"
                         + f"  |  Deadline {scope['seconds']}s"
                         + ("  |  Extended" if scope["extended"] else ""))
        if self.verbose:
            lines.extend("  " + safe(note) for note in header.get("limitations", []))
        if self.compact:
            lines.extend(["", self.ink("1;36", "MODE        OCT   CLASS  BASIC  OS   OWNER:GROUP  PATH")])
        return "\n".join(lines)

    def render(self, row: Record) -> str:
        kind = row["record"]
        if kind == "summary":
            title = "INTERRUPTED" if row["interrupted"] else "SUMMARY"
            counts = [f"{row[k]} {k}" for k in ("objects", "accounts", "skipped", "errors")
                      if k != "accounts" or row[k]]
            tone = "1;31" if row["errors"] or row["interrupted"] else "1;36"
            lines = []
            if self.compact:
                lines.append("  BASIC = mode bits   OS = access checks   "
                             + self.state("allowed", "rwx") + " granted  "
                             + self.state("denied", "-") + " denied  "
                             + self.state("unknown", "?") + " unknown  . N/A")
                lines.append("  Directory x = traversal. Checks are point-in-time observations.")
            lines.append(self.ink(tone, title) + "  " + "  |  ".join(counts))
            return "\n" + "\n".join(lines)
        if kind == "issue":
            tone = "33" if row["code"] in ("excluded", "filtered") else "1;31"
            return (self.ink(tone, row["code"].upper()) + "  " + safe(row["path"])
                    + "  " + safe(row["reason"]))
        if kind != "object":
            return "\n".join(self.fields({k: v for k, v in row.items() if k != "record"})) + "\n"

        user = row["owner"] or row["uid"]
        group = row["group"] or row["gid"]
        path = self.ink({"directory": "1;34", "symlink": "1;36"}.get(row["kind"], "1"),
                        row["path"])
        selected = row["basic_class"] or "n/a"
        basic = row["basic"]
        keys = ("read", "write", "execute")
        mode = "".join(c if basic[k] else "-" for c, k in zip("rwx", keys)) if basic else "..."
        observed = ""
        for letter, key in zip("rwx", keys):
            state = row["access"][key]["state"].value
            symbol = {"allowed": letter, "denied": "-", "not_applicable": "."}.get(state, "?")
            observed += self.state(state, symbol)
        tags = [key.upper() for key, present in row["special"].items() if present]
        mount = row["mount"]
        if mount:
            flags = set(mount["options"] + mount["super_options"])
            if row["depth"] == 0 or not self.compact:
                tags.extend(sorted(flags & {"ro", "noexec", "nosuid", "nodev"}))
        extra = row["extended"]
        tags.extend(k for k, v in extra["attributes"].items() if v is True)
        if extra["acl_result"]:
            tags.append("ACL")
        if extra["capability_hex"]:
            tags.append("file caps")
        if any(v.startswith(("malformed", "unavailable")) for v in extra["status"].values()):
            tags.append("partial metadata")
        badges = "".join(" " + self.ink("1;33", f"[{tag}]") for tag in tags)
        if self.compact:
            return (self.ink("36", row["symbolic"]) + "  " + self.ink("1", row["octal"])
                    + f"  {selected:<5}  {mode}    {observed}  "
                    + f"{safe(user)}:{safe(group)}  " + path + badges)

        lines = ["\n" + path + "  " + self.ink("36", row["kind"]) + badges,
                 f"  Owner {safe(user)} ({row['uid']})  Group {safe(group)} ({row['gid']})",
                 f"  {row['symbolic']}  {row['octal']}  class={selected}  basic={mode}  OS={observed}",
                 "  " + safe(row["basic_reason"])]
        lines.extend("  " + safe(note) for note in row["special_meaning"])
        if mount:
            lines.extend(self.fields({"mount": mount}))
        for label in ("access", "operations"):
            lines.append(self.ink("1;36", label.upper()))
            for key, decision in row[label].items():
                status = self.state(decision["state"].value)
                lines.append(f"  {key}: {status} ({safe(decision['method'])}) "
                             + safe(decision["reason"]))
                if self.verbose:
                    lines.extend("    " + safe(x) for x in decision["evidence"])
                    lines.extend("    " + safe(x) for x in decision["limitations"])
        if "collection" not in extra["status"]:
            lines.extend(self.fields({"extended": extra}))
        if self.verbose:
            lines.extend(self.fields({k: row[k] for k in (
                "size", "links", "inode", "device", "atime_ns", "mtime_ns", "ctime_ns"
            )}))
        lines.extend("  " + safe(note) for note in row["limitations"])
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
        enabled = (color and stream.isatty() and "NO_COLOR" not in os.environ
                   and os.environ.get("TERM") != "dumb")
        terminal = Terminal(enabled, verbose, header["command"])
        print(terminal.header(header), file=stream)

    def send(row: Record) -> None:
        nonlocal first
        if fmt == "json":
            stream.write(("" if first else ",") + json.dumps(row))
            first = False
        elif fmt == "ndjson":
            print(json.dumps(row), file=stream, flush=True)
        else:
            print(terminal.render(row), file=stream)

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
