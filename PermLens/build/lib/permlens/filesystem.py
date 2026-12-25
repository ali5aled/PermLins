"""Bounded, streaming traversal. No open of target data, even for FIFOs."""

from __future__ import annotations

import os
import posixpath
import stat
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .config import Scope
from .identity import fields, proc
from .models import Issue, Mount, Node

TYPES = {
    stat.S_IFDIR: "directory",
    stat.S_IFREG: "regular_file",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "character_device",
    stat.S_IFBLK: "block_device",
}
FLAGS = {"ro", "rw", "noexec", "nosuid", "nodev"}


def mounts(text: str) -> dict[int, Mount]:
    result = {}
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if sep and len(a) >= 6 and len(b) >= 3 and a[0].isdigit():
            number = int(a[0])
            result[number] = Mount(
                number, b[0], tuple(sorted(FLAGS.intersection(a[5].split(",")))),
                tuple(sorted(FLAGS.intersection(b[2].split(",")))),
            )
    return result


def mount_id(fd: int) -> int | None:
    value = fields(proc(f"fdinfo/{fd}") or "").get("mnt_id", "")
    return int(value) if value.isdecimal() else None


@contextmanager
def parent_fd(path: str) -> Iterator[tuple[int, str]]:
    flags = os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open("/", flags)
    try:
        parts = path[1:].split("/")
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd, parts[-1] or "."
    finally:
        os.close(fd)


@dataclass
class Budget:
    scope: Scope
    clock: Callable[[], float]
    end: float
    visited: int = 0
    stopped: bool = False

    def check(self, path: str, depth: int) -> Issue | None:
        if self.clock() >= self.end or self.visited >= self.scope.limit:
            self.stopped = True
            return Issue(path, depth, "budget", "deadline or maximum visited objects reached")
        self.visited += 1
        return None


def scan(scope: Scope, clock: Callable[[], float] = time.monotonic) -> Iterator[Node | Issue]:
    budget = Budget(scope, clock, clock() + scope.seconds)
    table = mounts(proc("mountinfo") or "")

    def visit(parent: int, name: str, path: str, depth: int,
              baseline: int | None) -> Iterator[Node | Issue]:
        stop = budget.check(path, depth)
        if stop:
            yield stop
            return
        if path in scope.exclude:
            yield Issue(path, depth, "excluded", "explicit subtree exclusion")
            return
        try:
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
            try:
                st = os.fstat(fd)
                mid = mount_id(fd)
                if depth and (mid is None or mid != baseline):
                    yield Issue(path, depth, "mount", "different or unconfirmed mount ID")
                    return
                kind = TYPES.get(stat.S_IFMT(st.st_mode), "unknown")
                matches = (
                    scope.kind in (None, kind)
                    and scope.owner in (None, st.st_uid)
                    and scope.group in (None, st.st_gid)
                )
                if matches or depth == 0:
                    yield Node(path, depth, kind, st, fd, parent, name,
                               table.get(mid) if mid is not None else None)
                else:
                    yield Issue(path, depth, "filtered", "metadata filter")
                if kind != "directory" or depth >= scope.depth:
                    return
                if mid is None:
                    yield Issue(path, depth, "mount", "cannot verify root mount, descent skipped")
                    return
                if clock() >= budget.end:
                    budget.stopped = True
                    yield Issue(path, depth, "budget", "deadline before listing")
                    return
                directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    with os.scandir(directory) as entries:
                        for entry in entries:
                            yield from visit(directory, entry.name, posixpath.join(path, entry.name),
                                             depth + 1, mid)
                            if budget.stopped:
                                return
                finally:
                    os.close(directory)
            finally:
                os.close(fd)
        except OSError as exc:
            yield Issue(path, depth, "filesystem", exc.strerror or str(exc), exc.errno)

    for root in scope.paths:
        try:
            with parent_fd(root) as (parent, name):
                yield from visit(parent, name, root, 0, None)
        except OSError as exc:
            yield Issue(root, 0, "root", exc.strerror or str(exc), exc.errno)
        if budget.stopped:
            break
