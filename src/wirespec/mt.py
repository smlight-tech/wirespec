# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""TI Z-Stack Monitor and Test (MT) serial framing and SYS command codecs (MT API §2.1, §3.8.1.2)."""

from __future__ import annotations

import struct
from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Final, Self, SupportsInt

__all__ = [
    "MT_DATA_MAX",
    "MT_FRAME_MAX",
    "MT_SOF",
    "MT_SUBSYSTEM_MASK",
    "MT_TYPE_MASK",
    "MtCap",
    "MtDeframer",
    "MtError",
    "MtFrame",
    "MtFrameError",
    "MtResetInd",
    "MtResetType",
    "MtRpcError",
    "MtRpcErrorCode",
    "MtStatus",
    "MtSubsystem",
    "MtSysCommand",
    "MtType",
    "decode_mt_frame",
    "decode_rpc_error",
    "decode_sys_ping_srsp",
    "decode_sys_reset_ind",
    "encode_mt_frame",
    "encode_sys_ping",
    "encode_sys_reset_req",
    "is_rpc_error",
    "mt_cmd0",
    "mt_fcs",
]

MT_SOF: Final = 0xFE
MT_DATA_MAX: Final = 250
MT_FRAME_MAX: Final = MT_DATA_MAX + 5
MT_TYPE_MASK: Final = 0xE0
MT_SUBSYSTEM_MASK: Final = 0x1F

_U16_LE: Final = struct.Struct("<H")


class MtError(ValueError):
    """Base error for TI Z-Stack Monitor and Test (MT) wire framing and codecs."""


class MtFrameError(MtError):
    """Invalid or malformed MT wire frame or payload."""


class MtType(IntEnum):
    """MT CMD0 message type bits (bits 7..5, Z-Stack MT API §2.1.2)."""

    POLL = 0x00
    SREQ = 0x20
    AREQ = 0x40
    SRSP = 0x60


class MtSubsystem(IntEnum):
    """MT CMD0 subsystem identifier bits (bits 4..0, Z-Stack MT API §2.1.2)."""

    RES0 = 0x00
    SYS = 0x01
    MAC = 0x02
    NWK = 0x03
    AF = 0x04
    ZDO = 0x05
    SAPI = 0x06
    UTIL = 0x07
    DEBUG = 0x08
    APP = 0x09
    APP_CNF = 0x0F


class MtSysCommand(IntEnum):
    """MT SYS subsystem CMD1 opcodes (CMD0 subsystem 0x01)."""

    RESET_REQ = 0x00
    PING = 0x01
    VERSION = 0x02
    ZS_CAPS = 0x73
    RUNTIME_SELECT = 0x7F
    RESET_IND = 0x80


class MtCap(IntFlag):
    """SYS_PING SRSP 16-bit capability flags (Z-Stack MT API §3.8.1.2)."""

    SYS = 0x0001
    MAC = 0x0002
    NWK = 0x0004
    AF = 0x0008
    ZDO = 0x0010
    SAPI = 0x0020
    UTIL = 0x0040
    DEBUG = 0x0080
    APP = 0x0100
    ZOAD = 0x1000
    ZS = 0x2000


class MtStatus(IntEnum):
    """Core Z-Stack MT status codes (`zcomdef.h`)."""

    SUCCESS = 0x00
    FAILURE = 0x01
    INVALID_PARAMETER = 0x02


class MtResetType(IntEnum):
    """SYS_RESET_REQ reset type (`0` hard, `1` soft)."""

    HARD = 0
    SOFT = 1


class MtRpcErrorCode(IntEnum):
    """MT RPC error status codes (`0x60 0x00` SRSP payload byte 0)."""

    SUBSYSTEM = 0x01
    COMMAND_ID = 0x02
    PARAMETER = 0x03
    LENGTH = 0x04
    EXT = 0x05
    NOMEM = 0x06


_VALID_TYPES: Final[frozenset[int]] = frozenset({MtType.POLL, MtType.SREQ, MtType.AREQ, MtType.SRSP})
_HOST_TYPES: Final[frozenset[int]] = frozenset({MtType.AREQ, MtType.SRSP})
_RPC_ERROR_CMD0: Final = MtType.SRSP | MtSubsystem.RES0


@dataclass(frozen=True, slots=True)
class MtFrame:
    """Decoded legacy MT serial frame without SOF, LEN, or FCS."""

    cmd0: int
    cmd1: int
    payload: bytes

    @property
    def frame_type(self) -> MtType:
        try:
            return MtType(self.cmd0 & MT_TYPE_MASK)
        except ValueError as err:
            raise MtFrameError(f"reserved MT RPC type in cmd0: 0x{self.cmd0:02X}") from err

    @property
    def subsystem(self) -> MtSubsystem | int:
        sub = self.cmd0 & MT_SUBSYSTEM_MASK
        try:
            return MtSubsystem(sub)
        except ValueError:
            return sub

    @property
    def is_rpc_error(self) -> bool:
        return self.cmd0 == _RPC_ERROR_CMD0 and self.cmd1 == 0x00

    @classmethod
    def build(
        cls,
        frame_type: MtType | SupportsInt,
        subsystem: MtSubsystem | SupportsInt,
        cmd1: SupportsInt,
        payload: Buffer = b"",
    ) -> Self:
        """Construct and validate an `MtFrame` without serializing wire framing."""
        c0 = mt_cmd0(frame_type, subsystem)
        c1 = _require_uint8(cmd1, "cmd1")
        view = memoryview(payload).cast("B")
        if len(view) > MT_DATA_MAX:
            raise MtFrameError(f"MT payload too large: {len(view)} bytes (max {MT_DATA_MAX})")
        return cls(cmd0=c0, cmd1=c1, payload=bytes(view))

    def to_bytes(self) -> bytes:
        """Encode this frame as `[0xFE, LEN, CMD0, CMD1, *DATA, FCS]`."""
        return encode_mt_frame(self.cmd0, self.cmd1, self.payload)

    @classmethod
    def from_bytes(cls, buf: Buffer) -> Self:
        """Decode a single exact MT wire frame, rejecting trailing bytes."""
        mv = memoryview(buf).cast("B")
        frame, consumed = decode_mt_frame(mv)
        if consumed != len(mv):
            raise MtFrameError(f"unexpected trailing bytes after MT frame ({len(mv) - consumed})")
        return cls(cmd0=frame.cmd0, cmd1=frame.cmd1, payload=frame.payload)


@dataclass(frozen=True, slots=True)
class MtResetInd:
    """Decoded `SYS_RESET_IND` (`0x41 0x80`) indication payload."""

    reason: int
    transport_rev: int
    product_id: int
    major_rel: int
    minor_rel: int
    maint_rel: int


@dataclass(frozen=True, slots=True)
class MtRpcError:
    """Decoded MT RPC error response (`0x60 0x00`)."""

    error_code: int
    req_cmd0: int
    req_cmd1: int


def _require_uint8(value: SupportsInt, name: str) -> int:
    if isinstance(value, bool):
        raise MtFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= 0xFF:
        raise MtFrameError(f"{name} must fit in uint8, got {num}")

    return num


def mt_cmd0(frame_type: SupportsInt, subsystem: SupportsInt) -> int:
    """Combine MT message type and subsystem into a `CMD0` octet."""
    if isinstance(frame_type, bool):
        raise MtFrameError("frame_type must be an integer, got bool")
    if isinstance(subsystem, bool):
        raise MtFrameError("subsystem must be an integer, got bool")

    ft = int(frame_type)
    if ft not in _VALID_TYPES:
        raise MtFrameError(f"invalid MT frame_type: 0x{ft:02X}")

    sub = int(subsystem)
    if not 0 <= sub <= MT_SUBSYSTEM_MASK:
        raise MtFrameError(f"MT subsystem must be 0..=31, got {sub}")

    return ft | sub


def mt_fcs(data: Buffer) -> int:
    """Compute the MT XOR FCS over `[LEN, CMD0, CMD1, *DATA]`."""
    acc = 0
    for byte in memoryview(data).cast("B"):
        acc ^= byte
    return acc


def encode_mt_frame(
    cmd0: SupportsInt,
    cmd1: SupportsInt,
    payload: Buffer = b"",
) -> bytes:
    """Encode a legacy MT frame: `[0xFE, LEN, CMD0, CMD1, *DATA, FCS]`."""
    c0 = _require_uint8(cmd0, "cmd0")
    if (c0 & MT_TYPE_MASK) not in _VALID_TYPES:
        raise MtFrameError(f"reserved MT RPC type in cmd0: 0x{c0:02X}")

    c1 = _require_uint8(cmd1, "cmd1")

    view = memoryview(payload).cast("B")
    length = len(view)
    if length > MT_DATA_MAX:
        raise MtFrameError(f"MT payload too large: {length} bytes (max {MT_DATA_MAX})")

    body = bytes((length, c0, c1)) + bytes(view)
    return bytes((MT_SOF,)) + body + bytes((mt_fcs(body),))


def decode_mt_frame(buf: Buffer) -> tuple[MtFrame, int]:
    """Decode one legacy MT frame from `buf`, returning `(frame, consumed)`."""
    mv = memoryview(buf).cast("B")
    if len(mv) < 5:
        raise MtFrameError(f"incomplete MT frame: need at least 5 bytes, have {len(mv)}")

    if mv[0] != MT_SOF:
        raise MtFrameError(f"invalid MT SOF 0x{mv[0]:02X} (expected 0x{MT_SOF:02X})")

    length = mv[1]
    if length > MT_DATA_MAX:
        raise MtFrameError(f"MT length {length} exceeds maximum {MT_DATA_MAX}")

    if (mv[2] & MT_TYPE_MASK) not in _VALID_TYPES:
        raise MtFrameError(f"reserved MT RPC type in cmd0: 0x{mv[2]:02X}")

    total = 5 + length
    if len(mv) < total:
        raise MtFrameError(f"incomplete MT frame: need {total} bytes, have {len(mv)}")

    expected = mt_fcs(mv[1 : 4 + length])
    actual = mv[4 + length]
    if actual != expected:
        raise MtFrameError(f"MT FCS mismatch: expected 0x{expected:02X}, got 0x{actual:02X}")

    return MtFrame(cmd0=mv[2], cmd1=mv[3], payload=bytes(mv[4 : 4 + length])), total


class MtDeframer:
    """Bounded streaming deframer for legacy `0xFE` MT frames (set `host_side` to drop SREQ/POLL)."""

    def __init__(self, *, host_side: bool = False) -> None:
        self._host_side = host_side
        self._buf = bytearray()
        self.dropped_frames: int = 0

    def reset(self) -> None:
        """Discard buffered partial bytes and reset `dropped_frames`."""
        self._buf.clear()
        self.dropped_frames = 0

    def feed(self, data: Buffer) -> list[MtFrame]:
        """Append incoming wire bytes and return all valid decoded MT frames."""
        chunk = memoryview(data).cast("B")
        if not chunk:
            return []

        buf = self._buf
        buf.extend(chunk)
        buf_len = len(buf)
        pos = 0
        allowed_types = _HOST_TYPES if self._host_side else _VALID_TYPES
        frames: list[MtFrame] = []

        while pos < buf_len:
            if buf[pos] != MT_SOF:
                next_sof = buf.find(MT_SOF, pos)
                if next_sof < 0:
                    pos = buf_len
                    break
                pos = next_sof

            avail = buf_len - pos
            if avail < 2:
                break

            length = buf[pos + 1]
            if length > MT_DATA_MAX:
                self.dropped_frames += 1
                pos += 1
                continue

            if avail >= 3 and (buf[pos + 2] & MT_TYPE_MASK) not in allowed_types:
                self.dropped_frames += 1
                pos += 1
                continue

            total = 5 + length
            if avail < total:
                break

            expected = mt_fcs(memoryview(buf)[pos + 1 : pos + 4 + length])
            if buf[pos + 4 + length] != expected:
                self.dropped_frames += 1
                pos += 1
                continue

            frames.append(
                MtFrame(
                    cmd0=buf[pos + 2],
                    cmd1=buf[pos + 3],
                    payload=bytes(buf[pos + 4 : pos + 4 + length]),
                )
            )
            pos += total

        if pos >= buf_len:
            buf.clear()
        elif pos > 0:
            del buf[:pos]

        return frames


def encode_sys_ping() -> bytes:
    """Encode a `SYS_PING` SREQ frame (`0x21 0x01`)."""
    return encode_mt_frame(mt_cmd0(MtType.SREQ, MtSubsystem.SYS), MtSysCommand.PING)


def decode_sys_ping_srsp(frame: MtFrame) -> int:
    """Decode the 16-bit capability mask from a `SYS_PING` SRSP (`0x61 0x01`)."""
    expected_cmd0 = mt_cmd0(MtType.SRSP, MtSubsystem.SYS)
    if frame.cmd0 != expected_cmd0 or frame.cmd1 != MtSysCommand.PING:
        raise MtFrameError(f"expected SYS_PING SRSP (0x61 0x01), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")

    if len(frame.payload) != 2:
        raise MtFrameError(f"SYS_PING SRSP payload must be 2 bytes, got {len(frame.payload)}")

    (caps,) = _U16_LE.unpack(frame.payload)
    return int(caps)


def encode_sys_reset_req(reset_type: MtResetType | SupportsInt = MtResetType.HARD) -> bytes:
    """Encode a `SYS_RESET_REQ` AREQ frame (`0x41 0x00`; `0` hard or `1` soft)."""
    if isinstance(reset_type, bool):
        raise MtFrameError(f"SYS_RESET_REQ type must be 0 or 1, got {reset_type!r}")
    try:
        mode = MtResetType(int(reset_type))
    except ValueError as err:
        raise MtFrameError(f"SYS_RESET_REQ type must be 0 or 1, got {reset_type!r}") from err

    return encode_mt_frame(mt_cmd0(MtType.AREQ, MtSubsystem.SYS), MtSysCommand.RESET_REQ, bytes((int(mode),)))


def decode_sys_reset_ind(frame: MtFrame) -> MtResetInd:
    """Decode a `SYS_RESET_IND` AREQ frame (`0x41 0x80`)."""
    expected_cmd0 = mt_cmd0(MtType.AREQ, MtSubsystem.SYS)
    if frame.cmd0 != expected_cmd0 or frame.cmd1 != MtSysCommand.RESET_IND:
        raise MtFrameError(f"expected SYS_RESET_IND AREQ (0x41 0x80), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")

    if len(frame.payload) != 6:
        raise MtFrameError(f"SYS_RESET_IND payload must be 6 bytes, got {len(frame.payload)}")

    reason, transport_rev, product_id, major_rel, minor_rel, maint_rel = frame.payload
    return MtResetInd(
        reason=reason,
        transport_rev=transport_rev,
        product_id=product_id,
        major_rel=major_rel,
        minor_rel=minor_rel,
        maint_rel=maint_rel,
    )


def is_rpc_error(frame: MtFrame) -> bool:
    """Return True if `frame` is an MT RPC error SRSP (`0x60 0x00`)."""
    return frame.is_rpc_error


def decode_rpc_error(frame: MtFrame) -> MtRpcError:
    """Decode an MT RPC error SRSP (`0x60 0x00`) payload."""
    if not is_rpc_error(frame):
        raise MtFrameError(f"expected MT RPC error (0x60 0x00), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")

    if len(frame.payload) != 3:
        raise MtFrameError(f"MT RPC error payload must be 3 bytes, got {len(frame.payload)}")

    error_code, req_cmd0, req_cmd1 = frame.payload
    return MtRpcError(error_code=error_code, req_cmd0=req_cmd0, req_cmd1=req_cmd1)
