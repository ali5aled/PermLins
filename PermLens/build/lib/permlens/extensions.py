"""Optional observations on pinned descriptors, never arbitrary file data."""

from __future__ import annotations

import ctypes
import errno
import os
import struct
import sys
from dataclasses import dataclass, field

from . import acl
from .models import Identity, Node


@dataclass
class Extras:
    attributes: dict[str, bool | None] = field(
        default_factory=lambda: {"immutable": None, "append_only": None}
    )
    status: dict[str, str] = field(default_factory=dict)
    access_acl: tuple[acl.Entry, ...] | None = None
    default_acl: tuple[acl.Entry, ...] | None = None
    acl_result: tuple[str, int] | None = None
    capability_hex: str | None = None
    selinux: str | None = None


def attributes(fd: int) -> dict[str, bool | None]:
    # Linux statx fixed-width ABI. AT_EMPTY_PATH queries the O_PATH handle.
    if sys.platform != "linux":
        raise NotImplementedError
    function = ctypes.CDLL(None, use_errno=True).statx
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    function.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(256)
    if function(fd, b"", 0x1000 | 0x100, 0x7FF, buffer):
        raise OSError(ctypes.get_errno(), "statx failed")
    value = struct.unpack_from("=Q", buffer, 8)[0]
    mask = struct.unpack_from("=Q", buffer, 56)[0]
    return {name: bool(value & bit) if mask & bit else None
            for name, bit in (("immutable", 16), ("append_only", 32))}


def collect(node: Node, actor: Identity, enabled: bool) -> Extras:
    result = Extras()
    if not enabled or node.kind == "symlink":
        result.status["collection"] = "link excluded" if enabled else "disabled"
        return result
    try:
        result.attributes = attributes(node.fd)
    except (OSError, AttributeError, NotImplementedError):
        result.status["attributes"] = "unavailable"
    names = ["system.posix_acl_access", "security.capability", "security.selinux"]
    if node.kind == "directory":
        names.append("system.posix_acl_default")
    for name in names:
        try:
            # The only magic link traversed is our own pinned non-symlink descriptor.
            raw = os.getxattr(f"/proc/self/fd/{node.fd}", name)
            if name == "security.capability":
                result.capability_hex = raw.hex()
            elif name == "security.selinux":
                result.selinux = raw.rstrip(b"\0").decode()
            elif name.endswith("default"):
                result.default_acl = acl.parse(raw)
            else:
                result.access_acl = acl.parse(raw)
                result.acl_result = acl.evaluate(
                    result.access_acl, node.info.st_uid, node.info.st_gid, actor
                )
            result.status[name] = "observed"
        except OSError as exc:
            result.status[name] = ("no data or hidden" if exc.errno == errno.ENODATA
                                   else f"unavailable errno={exc.errno}")
        except (ValueError, AttributeError, NotImplementedError):
            result.status[name] = "malformed or unsupported"
    return result
