"""Typed boundaries for the scanner, evaluator and presentation layer."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import Enum


class State(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    UNKNOWN = "unknown"
    CONDITIONAL = "conditional"
    NA = "not_applicable"


@dataclass(frozen=True)
class Decision:
    state: State
    method: str
    evidence: tuple[str, ...]
    reason: str
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class Identity:
    uid: int
    euid: int
    gid: int
    egid: int
    saved_uid: int | None = None
    saved_gid: int | None = None
    fsuid: int | None = None
    fsgid: int | None = None
    supplementary: tuple[int, ...] = ()
    username: str | None = None
    primary_group: str | None = None
    supplementary_names: tuple[str | None, ...] = ()
    capabilities: int | None = None
    context: str | None = None

    @property
    def subject(self) -> int:
        return self.euid if self.fsuid is None else self.fsuid

    @property
    def groups(self) -> tuple[int, ...]:
        primary = self.egid if self.fsgid is None else self.fsgid
        return tuple(sorted({primary, *self.supplementary}))


@dataclass(frozen=True)
class Mount:
    number: int
    filesystem: str
    options: tuple[str, ...]
    super_options: tuple[str, ...]


@dataclass(frozen=True)
class Issue:
    path: str
    depth: int
    code: str
    reason: str
    errno: int | None = None


@dataclass(frozen=True)
class Node:
    """Descriptors are borrowed until the scanner resumes."""

    path: str
    depth: int
    kind: str
    info: os.stat_result
    fd: int
    parent: int
    name: str
    mount: Mount | None
