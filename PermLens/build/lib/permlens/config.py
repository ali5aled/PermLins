"""Validate lexical scope without resolving or normalizing symbolic links."""

import math
from dataclasses import dataclass


def absolute(path: str) -> str:
    if path == "/":
        return path
    if not path.startswith("/") or "\x00" in path or any(
        part in ("", ".", "..") for part in path.split("/")[1:]
    ):
        raise ValueError("use an absolute Linux path without empty, . or .. components")
    return path


@dataclass(frozen=True)
class Scope:
    paths: tuple[str, ...]
    depth: int = 1
    limit: int = 10000
    seconds: float = 60
    exclude: tuple[str, ...] = ()
    kind: str | None = None
    owner: int | None = None
    group: int | None = None
    extended: bool = False

    def __post_init__(self) -> None:
        if not self.paths or not 0 <= self.depth <= 128 or self.limit < len(self.paths):
            raise ValueError("provide roots, depth 0..128 and a positive budget covering all roots")
        if not math.isfinite(self.seconds) or self.seconds <= 0:
            raise ValueError("deadline must be positive and finite")
        if any(n is not None and n < 0 for n in (self.owner, self.group)):
            raise ValueError("UID and GID filters must be nonnegative")
        for path in self.paths + self.exclude:
            absolute(path)
        for root in self.paths:
            if any(root == p or root.startswith(p.rstrip("/") + "/") for p in self.exclude):
                raise ValueError("an exclusion covers a requested root")
