"""Linux POSIX ACL xattr v2. Evaluate individual requested bits independently."""

import struct
from dataclasses import dataclass

from .models import Identity


@dataclass(frozen=True)
class Entry:
    tag: str
    qualifier: int | None
    bits: int


TAGS = {1: "owner", 2: "user", 4: "owning_group", 8: "group", 16: "mask", 32: "other"}


def parse(data: bytes) -> tuple[Entry, ...]:
    if data[:4] != struct.pack("<I", 2) or len(data) % 8 != 4:
        raise ValueError("invalid ACL version or length")
    records = []
    previous = (0, -1)
    for tag, bits, ident in struct.iter_unpack("<HHI", data[4:]):
        named = tag in (2, 8)
        if tag not in TAGS or bits > 7 or named == (ident == 0xFFFFFFFF):
            raise ValueError("invalid ACL tag, qualifier or permissions")
        if (tag, ident) <= previous:
            raise ValueError("duplicate or noncanonical ACL")
        previous = tag, ident
        records.append(Entry(TAGS[tag], ident if named else None, bits))
    tags = {e.tag for e in records}
    if not {"owner", "owning_group", "other"} <= tags:
        raise ValueError("missing base ACL entries")
    if {"user", "group"} & tags and "mask" not in tags:
        raise ValueError("named entries require a mask")
    return tuple(records)


def evaluate(entries: tuple[Entry, ...], uid: int, gid: int,
             actor: Identity) -> tuple[str, int]:
    base = {e.tag: e.bits for e in entries if e.qualifier is None}
    if uid == actor.subject:
        return "owner", base["owner"]
    mask = base.get("mask", 7)
    for entry in entries:
        if entry.tag == "user" and entry.qualifier == actor.subject:
            return "named user after mask", entry.bits & mask
    matching = [e.bits for e in entries if e.tag == "group" and e.qualifier in actor.groups]
    if gid in actor.groups:
        matching.append(base["owning_group"])
    if matching:
        bits = 0
        for value in matching:
            bits |= value
        return "matching groups after mask, per bit", bits & mask
    return "other", base["other"]
