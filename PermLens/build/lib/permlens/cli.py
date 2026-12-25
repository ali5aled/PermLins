"""PermLens entry points."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterable
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .config import Scope
from .filesystem import TYPES, scan
from .identity import accounts, snapshot
from .models import Identity
from .reporting import Record, emit, records


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="permlens", description="Explain Linux permissions")
    root.add_argument("--version", action="version", version=__version__)
    commands = root.add_subparsers(dest="command", required=True)
    for name in ("identity", "users", "groups", "doctor", "inspect", "explain", "scan"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("--format", choices=("text", "json", "ndjson"), default="text")
        cmd.add_argument("--no-color", action="store_true")
        cmd.add_argument("-v", "--verbose", action="store_true")
        if name in ("inspect", "explain", "scan"):
            cmd.add_argument("--path", required=True, action="append", help="absolute Linux path")
            cmd.add_argument("--extended", action="store_true", help="inspect ACLs and attributes")
        if name == "scan":
            cmd.add_argument("--recursive", action="store_true")
            cmd.add_argument("--max-depth", type=int)
            cmd.add_argument("--max-objects", type=int, default=10000)
            cmd.add_argument("--deadline", type=float, default=60, help="seconds")
            cmd.add_argument("--exclude", action="append", default=[])
            cmd.add_argument("--type", choices=[*TYPES.values(), "unknown"])
            cmd.add_argument("--owner", type=int, help="numeric UID")
            cmd.add_argument("--group", type=int, help="numeric GID")
            cmd.add_argument("--progress", action="store_true")
    return root


def scope_for(args: argparse.Namespace) -> Scope | None:
    if args.command in ("inspect", "explain"):
        if len(args.path) != 1:
            raise ValueError("inspect and explain require exactly one path")
        return Scope(tuple(args.path), 0, extended=args.extended)
    if args.command != "scan":
        return None
    depth = args.max_depth
    if depth is None:
        depth = 3 if args.recursive else 1
    if depth > 1 and not args.recursive:
        raise ValueError("depth above 1 requires --recursive")
    return Scope(tuple(args.path), depth, args.max_objects, args.deadline,
                 tuple(args.exclude), args.type, args.owner, args.group, args.extended)


def data(command: str, scope: Scope | None, actor: Identity) -> Iterable[Record]:
    if scope:
        yield from records(scan(scope), actor, scope.extended)
    elif command in ("users", "groups"):
        for row in accounts(actor, command == "groups"):
            yield {"record": command[:-1], **row}


def main(argv: list[str] | None = None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    try:
        scope = scope_for(args)
    except ValueError as exc:
        cli.error(str(exc))
    supported = sys.platform == "linux" and hasattr(os, "O_PATH")
    if not supported and args.command != "doctor":
        cli.error("Linux with O_PATH required. No audit performed.")
    try:
        actor = snapshot() if supported else None
        identity = None if actor is None else dict(
            **asdict(actor), subject=actor.subject, applicable_groups=actor.groups
        )
        header = {
            "schema_version": "1.0", "version": __version__, "command": args.command,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "environment": {
                "platform": sys.platform, "linux_supported": supported,
                "effective_ids": os.access in os.supports_effective_ids,
                "nofollow": os.access in os.supports_follow_symlinks,
                "dir_fd": os.access in os.supports_dir_fd,
            },
            "scope": asdict(scope) if scope else None, "identity": identity,
            "limitations": [
                "Missing filesystem IDs fall back to effective IDs for mode calculations.",
                "Namespace mappings, capabilities, SELinux, AppArmor and NSS may limit inference.",
                "No operation is attempted to confirm authorization.",
            ],
        }
        return emit(header, data(args.command, scope, actor) if actor else (), args.format,
                    args.verbose or args.command == "explain", getattr(args, "progress", False),
                    not args.no_color)
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"permlens: {exc!r}", file=sys.stderr)
        return 1
