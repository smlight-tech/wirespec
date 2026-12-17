# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""OpenThread Spinel and HDLC-Lite codec (`draft-rquattle-spinel-unified-00` §2.1, §3.2, §A.1.2)."""

from __future__ import annotations

from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, Self, SupportsInt

__all__ = [
    "HDLC_CRC16_POLY",
    "HDLC_ESCAPE",
    "HDLC_ESCAPED_BYTES",
    "HDLC_ESCAPE_XOR",
    "HDLC_FCS_GOOD",
    "HDLC_FCS_INIT",
    "HDLC_FLAG",
    "HDLC_MAX_FRAME_SIZE",
    "HDLC_MAX_PAYLOAD_SIZE",
    "HDLC_VENDOR_SPEC",
    "HDLC_XOFF",
    "HDLC_XON",
    "SPINEL_HEADER_FLAG_MASK",
    "SPINEL_HEADER_FLAG_VALUE",
    "SPINEL_MAX_PACKED_UINT",
    "HdlcDeframer",
    "HdlcFrameError",
    "SpinelCommand",
    "SpinelError",
    "SpinelFrame",
    "SpinelFrameError",
    "SpinelProperty",
    "SpinelResetType",
    "SpinelStatus",
    "decode_hdlc_frame",
    "decode_last_status",
    "decode_ncp_version",
    "decode_protocol_version",
    "decode_spinel_frame",
    "decode_spinel_hdlc",
    "decode_spinel_uint",
    "encode_hdlc_frame",
    "encode_prop_get",
    "encode_prop_set",
    "encode_reset",
    "encode_spinel_frame",
    "encode_spinel_hdlc",
    "encode_spinel_uint",
    "hdlc_crc16",
    "spinel_header",
]

HDLC_FLAG: Final = 0x7E
HDLC_ESCAPE: Final = 0x7D
HDLC_ESCAPE_XOR: Final = 0x20
HDLC_XON: Final = 0x11
HDLC_XOFF: Final = 0x13
HDLC_VENDOR_SPEC: Final = 0xF8
HDLC_ESCAPED_BYTES: Final[frozenset[int]] = frozenset(
    {
        HDLC_FLAG,
        HDLC_ESCAPE,
        HDLC_XON,
        HDLC_XOFF,
        HDLC_VENDOR_SPEC,
    }
)

HDLC_CRC16_POLY: Final = 0x8408
HDLC_FCS_INIT: Final = 0xFFFF
HDLC_FCS_GOOD: Final = 0xF0B8
HDLC_MAX_PAYLOAD_SIZE: Final = 1300
HDLC_MAX_FRAME_SIZE: Final = HDLC_MAX_PAYLOAD_SIZE + 2

SPINEL_HEADER_FLAG_MASK: Final = 0xC0
SPINEL_HEADER_FLAG_VALUE: Final = 0x80
SPINEL_MAX_PACKED_UINT: Final = 0x1F_FFFF


def _build_crc16_kermit_table() -> tuple[int, ...]:
    table: list[int] = []
    for index in range(256):
        crc = index
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ HDLC_CRC16_POLY
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC16_KERMIT_TABLE: Final[tuple[int, ...]] = _build_crc16_kermit_table()


class SpinelError(ValueError):
    """Base error for Spinel and HDLC-Lite framing."""


class HdlcFrameError(SpinelError):
    """Invalid or malformed HDLC-Lite frame."""


class SpinelFrameError(SpinelError):
    """Invalid or malformed Spinel command/property frame."""


class SpinelCommand(IntEnum):
    """OpenThread Spinel command identifiers (`spinel.h`)."""

    NOOP = 0
    RESET = 1
    PROP_VALUE_GET = 2
    PROP_VALUE_SET = 3
    PROP_VALUE_INSERT = 4
    PROP_VALUE_REMOVE = 5
    PROP_VALUE_IS = 6
    PROP_VALUE_INSERTED = 7
    PROP_VALUE_REMOVED = 8


_PROPERTY_COMMANDS: Final[frozenset[int]] = frozenset(
    {
        SpinelCommand.PROP_VALUE_GET,
        SpinelCommand.PROP_VALUE_SET,
        SpinelCommand.PROP_VALUE_INSERT,
        SpinelCommand.PROP_VALUE_REMOVE,
        SpinelCommand.PROP_VALUE_IS,
        SpinelCommand.PROP_VALUE_INSERTED,
        SpinelCommand.PROP_VALUE_REMOVED,
    }
)


class SpinelProperty(IntEnum):
    """Core and ZeroStack vendor Spinel property identifiers."""

    LAST_STATUS = 0
    PROTOCOL_VERSION = 1
    NCP_VERSION = 2
    INTERFACE_TYPE = 3
    VENDOR_ID = 4
    CAPS = 5
    HWADDR = 8
    VENDOR_RUNTIME_SELECT_LEGACY = 0x3C20
    VENDOR_RUNTIME_SELECT = 0x3C80
    VENDOR_RUNTIME_CAPS = 0x3C81
    VENDOR_MODEL_NAME = 0x3C82


class SpinelResetType(IntEnum):
    """OpenThread Spinel reset types (`openthread-spinel-h` Table 3.30)."""

    PLATFORM = 0x01
    STACK = 0x02
    BOOTLOADER = 0x03


class SpinelStatus(IntEnum):
    """OpenThread Spinel status identifiers (`spinel.h`)."""

    OK = 0
    FAILURE = 1
    UNIMPLEMENTED = 2
    INVALID_ARGUMENT = 3
    INVALID_STATE = 4
    INVALID_COMMAND = 5
    INVALID_INTERFACE = 6
    INTERNAL_ERROR = 7
    SECURITY_ERROR = 8
    PARSE_ERROR = 9
    IN_PROGRESS = 10
    NOMEM = 11
    BUSY = 12
    PROP_NOT_FOUND = 13
    DROPPED = 14
    EMPTY = 15
    CMD_TOO_BIG = 16
    NO_ACK = 17
    CCA_FAILURE = 18
    ALREADY = 19
    ITEM_NOT_FOUND = 20
    NOT_CAPABLE = 23

    RESET_POWER_ON = 112
    RESET_EXTERNAL = 113
    RESET_SOFTWARE = 114
    RESET_FAULT = 115
    RESET_CRASH = 116
    RESET_ASSERT = 117
    RESET_OTHER = 118
    RESET_UNKNOWN = 119
    RESET_WATCHDOG = 120


@dataclass(frozen=True, slots=True)
class SpinelFrame:
    """Decoded Spinel frame without HDLC-Lite framing or FCS."""

    nli: int
    tid: int
    command: int
    prop: int | None
    value: bytes

    def to_bytes(self) -> bytes:
        """Encode this frame as unframed Spinel bytes."""
        return encode_spinel_frame(self.command, tid=self.tid, nli=self.nli, prop=self.prop, value=self.value)

    def to_hdlc(self) -> bytes:
        """Encode this frame wrapped in HDLC-Lite framing."""
        return encode_hdlc_frame(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: Buffer) -> Self:
        """Decode an unframed Spinel payload into `SpinelFrame`."""
        frame = decode_spinel_frame(payload)
        return cls(nli=frame.nli, tid=frame.tid, command=frame.command, prop=frame.prop, value=frame.value)

    @classmethod
    def from_hdlc(cls, frame: Buffer) -> Self:
        """Decode an HDLC-Lite wire frame into `SpinelFrame`."""
        return cls.from_bytes(decode_hdlc_frame(frame))

    @classmethod
    def reset(
        cls,
        reset_type: SpinelResetType | SupportsInt | None = None,
        *,
        tid: SupportsInt = 0,
        nli: SupportsInt = 0,
    ) -> Self:
        """Build a `SPINEL_CMD_RESET` (0x01) frame (`openthread-spinel-h` §3.31.2)."""
        tid_val = _require_uint(tid, "tid", 0x0F)
        nli_val = _require_uint(nli, "nli", 0x03)
        if reset_type is None:
            payload = b""
        else:
            reset_val = _require_uint(reset_type, "reset_type", 0xFF)
            payload = bytes((reset_val,))
        return cls(
            nli=nli_val,
            tid=tid_val,
            command=SpinelCommand.RESET,
            prop=None,
            value=payload,
        )

    @classmethod
    def prop_get(cls, prop: SupportsInt, *, tid: SupportsInt = 1, nli: SupportsInt = 0) -> Self:
        """Build a `PROP_VALUE_GET` frame."""
        tid_val = _require_uint(tid, "tid", 0x0F)
        nli_val = _require_uint(nli, "nli", 0x03)
        prop_val = _require_uint(prop, "prop", SPINEL_MAX_PACKED_UINT)
        return cls(
            nli=nli_val,
            tid=tid_val,
            command=SpinelCommand.PROP_VALUE_GET,
            prop=prop_val,
            value=b"",
        )

    @classmethod
    def prop_set(
        cls,
        prop: SupportsInt,
        value: Buffer = b"",
        *,
        tid: SupportsInt = 1,
        nli: SupportsInt = 0,
    ) -> Self:
        """Build a `PROP_VALUE_SET` frame."""
        tid_val = _require_uint(tid, "tid", 0x0F)
        nli_val = _require_uint(nli, "nli", 0x03)
        prop_val = _require_uint(prop, "prop", SPINEL_MAX_PACKED_UINT)
        return cls(
            nli=nli_val,
            tid=tid_val,
            command=SpinelCommand.PROP_VALUE_SET,
            prop=prop_val,
            value=bytes(memoryview(value).cast("B")),
        )


def _require_uint(value: SupportsInt, name: str, max_value: int) -> int:
    if isinstance(value, bool):
        raise SpinelFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= max_value:
        raise SpinelFrameError(f"{name} out of range 0..={max_value}: {num}")

    return num


def hdlc_crc16(data: Buffer, init: int = HDLC_FCS_INIT) -> int:
    """Compute CRC-16/X-25 (RFC 1662: poly `0x8408`, init `0xFFFF`, complemented, residual `0xF0B8`)."""
    if isinstance(init, bool):
        raise HdlcFrameError("init must be an integer, got bool")

    crc = int(init) & 0xFFFF
    table = _CRC16_KERMIT_TABLE
    for byte in memoryview(data).cast("B"):
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]

    return crc


def _append_escaped(out: bytearray, byte: int) -> None:
    if byte in HDLC_ESCAPED_BYTES:
        out.append(HDLC_ESCAPE)
        out.append(byte ^ HDLC_ESCAPE_XOR)
    else:
        out.append(byte)


def encode_hdlc_frame(payload: Buffer) -> bytes:
    """Encode a payload as `0x7E + escaped(payload + ~CRC16_LE) + 0x7E`."""
    view = memoryview(payload).cast("B")
    if not view:
        raise HdlcFrameError("HDLC-Lite payload cannot be empty")

    if len(view) > HDLC_MAX_PAYLOAD_SIZE:
        raise HdlcFrameError(f"HDLC-Lite payload too large: {len(view)} bytes (max {HDLC_MAX_PAYLOAD_SIZE})")

    fcs = (~hdlc_crc16(view)) & 0xFFFF
    out = bytearray((HDLC_FLAG,))
    for byte in view:
        _append_escaped(out, byte)
    _append_escaped(out, fcs & 0xFF)
    _append_escaped(out, (fcs >> 8) & 0xFF)
    out.append(HDLC_FLAG)

    return bytes(out)


def decode_hdlc_frame(frame: Buffer) -> bytes:
    """Decode and CRC-verify one complete HDLC-Lite wire frame."""
    mv = memoryview(frame).cast("B")
    mv_len = len(mv)
    if not mv or mv[0] != HDLC_FLAG:
        raise HdlcFrameError("HDLC-Lite frame must begin with 0x7E flag")

    start = 1
    while start < mv_len and mv[start] == HDLC_FLAG:
        start += 1
    if start == mv_len:
        raise HdlcFrameError("empty HDLC-Lite frame")

    raw = bytearray()
    in_escape = False
    closed = False

    for idx in range(start, mv_len):
        byte = mv[idx]
        if byte == HDLC_FLAG:
            if any(mv[tail] != HDLC_FLAG for tail in range(idx + 1, mv_len)):
                raise HdlcFrameError("unexpected trailing bytes after closing HDLC-Lite flag")
            closed = True
            break

        # HDLC-Lite skips XON/XOFF anywhere in the stream, including mid-escape.
        if byte in (HDLC_XON, HDLC_XOFF):
            continue

        if in_escape:
            if byte == HDLC_ESCAPE:
                raise HdlcFrameError("malformed escaped 0x7D")
            in_escape = False
            decoded = byte ^ HDLC_ESCAPE_XOR
        elif byte == HDLC_ESCAPE:
            in_escape = True
            continue
        else:
            decoded = byte

        if len(raw) >= HDLC_MAX_FRAME_SIZE:
            raise HdlcFrameError(f"HDLC-Lite unescaped frame exceeds {HDLC_MAX_FRAME_SIZE} bytes")
        raw.append(decoded)

    if not closed:
        raise HdlcFrameError("incomplete HDLC-Lite frame: missing closing 0x7E flag")
    if in_escape:
        raise HdlcFrameError("dangling 0x7D escape at closing HDLC-Lite flag")
    if not raw:
        raise HdlcFrameError("empty HDLC-Lite frame")
    if len(raw) < 3:
        raise HdlcFrameError(f"HDLC-Lite frame too short: {len(raw)} bytes (need >= 3)")

    if hdlc_crc16(raw) != HDLC_FCS_GOOD:
        raise HdlcFrameError("HDLC-Lite CRC-16 mismatch")

    return bytes(raw[:-2])


class HdlcDeframer:
    """Bounded streaming deframer for HDLC-Lite (`0x7E`) frames."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._in_escape = False
        self._aborted = False
        self.dropped_frames: int = 0

    def reset(self) -> None:
        """Clear partial frame state and reset `dropped_frames`."""
        self._buf.clear()
        self._in_escape = False
        self._aborted = False
        self.dropped_frames = 0

    def feed(self, data: Buffer) -> list[bytes]:
        """Feed incoming wire bytes and return verified unescaped payloads."""
        frames: list[bytes] = []
        buf = self._buf

        for byte in memoryview(data).cast("B"):
            if byte == HDLC_FLAG:
                raw_len = len(buf)
                was_escape = self._in_escape
                was_aborted = self._aborted

                self._in_escape = False
                self._aborted = False

                if was_escape or was_aborted:
                    buf.clear()
                    self.dropped_frames += 1
                    continue

                if raw_len == 0:
                    continue

                raw = bytes(buf)
                buf.clear()
                if raw_len < 3 or hdlc_crc16(raw) != HDLC_FCS_GOOD:
                    self.dropped_frames += 1
                    continue

                frames.append(raw[:-2])
                continue

            if self._aborted:
                continue

            if byte in (HDLC_XON, HDLC_XOFF):
                continue

            if self._in_escape:
                self._in_escape = False
                if byte == HDLC_ESCAPE:
                    self._aborted = True
                    continue
                decoded = byte ^ HDLC_ESCAPE_XOR
            elif byte == HDLC_ESCAPE:
                self._in_escape = True
                continue
            else:
                decoded = byte

            if len(buf) >= HDLC_MAX_FRAME_SIZE:
                self._aborted = True
            else:
                buf.append(decoded)

        return frames


def encode_spinel_uint(value: SupportsInt) -> bytes:
    """Encode an integer (`0..=0x1FFFFF`) as Spinel packed uint."""
    num = _require_uint(value, "value", SPINEL_MAX_PACKED_UINT)

    out = bytearray()
    while True:
        chunk = num & 0x7F
        num >>= 7
        if num == 0:
            out.append(chunk)
            return bytes(out)
        out.append(chunk | 0x80)


def decode_spinel_uint(data: Buffer, offset: int = 0) -> tuple[int, int]:
    """Decode a Spinel packed uint at `offset`, returning `(value, next_offset)`."""
    if isinstance(offset, bool):
        raise SpinelFrameError("offset must be an integer, got bool")

    mv = memoryview(data).cast("B")
    if offset < 0 or offset >= len(mv):
        raise SpinelFrameError("unexpected EOF while decoding Spinel packed uint")

    value = 0
    remaining = len(mv) - offset
    limit = min(3, remaining)

    for index in range(limit):
        byte = mv[offset + index]
        if index > 0 and byte == 0:
            raise SpinelFrameError("overlong Spinel packed uint encoding")

        value |= (byte & 0x7F) << (7 * index)
        if (byte & 0x80) == 0:
            return value, offset + index + 1

    if remaining < 3:
        raise SpinelFrameError("unexpected EOF while decoding Spinel packed uint")

    raise SpinelFrameError("Spinel packed uint exceeds 3-byte maximum")


def spinel_header(tid: SupportsInt, nli: SupportsInt = 0) -> int:
    """Encode a Spinel header octet: flag `0b10`, `nli` (0..3), `tid` (0..15)."""
    tid_val = _require_uint(tid, "tid", 0x0F)
    nli_val = _require_uint(nli, "nli", 0x03)
    return SPINEL_HEADER_FLAG_VALUE | (nli_val << 4) | tid_val


def encode_spinel_frame(
    command: SupportsInt,
    *,
    tid: SupportsInt = 1,
    nli: SupportsInt = 0,
    prop: SupportsInt | None = None,
    value: Buffer = b"",
) -> bytes:
    """Encode an unframed Spinel payload: `header + cmd [+ prop] + value`."""
    head = spinel_header(tid=tid, nli=nli)
    cmd = _require_uint(command, "command", SPINEL_MAX_PACKED_UINT)

    out = bytearray((head,))
    out.extend(encode_spinel_uint(cmd))

    if cmd in _PROPERTY_COMMANDS:
        if prop is None:
            raise SpinelFrameError(f"Spinel command {cmd} requires a property identifier")
        out.extend(encode_spinel_uint(_require_uint(prop, "prop", SPINEL_MAX_PACKED_UINT)))
    elif prop is not None:
        raise SpinelFrameError(f"Spinel command {cmd} does not take a property identifier")

    out.extend(memoryview(value).cast("B"))
    return bytes(out)


def decode_spinel_frame(payload: Buffer) -> SpinelFrame:
    """Decode an unframed Spinel payload into `SpinelFrame`."""
    mv = memoryview(payload).cast("B")
    if not mv:
        raise SpinelFrameError("empty Spinel frame")

    head = mv[0]
    if (head & SPINEL_HEADER_FLAG_MASK) != SPINEL_HEADER_FLAG_VALUE:
        raise SpinelFrameError(f"invalid Spinel header byte 0x{head:02X}")

    nli = (head >> 4) & 0x03
    tid = head & 0x0F
    command, pos = decode_spinel_uint(mv, 1)

    if command in _PROPERTY_COMMANDS:
        prop, pos = decode_spinel_uint(mv, pos)
    else:
        prop = None

    return SpinelFrame(nli=nli, tid=tid, command=command, prop=prop, value=bytes(mv[pos:]))


def encode_spinel_hdlc(
    command: SupportsInt,
    *,
    tid: SupportsInt = 1,
    nli: SupportsInt = 0,
    prop: SupportsInt | None = None,
    value: Buffer = b"",
) -> bytes:
    """Encode a Spinel command frame wrapped in HDLC-Lite framing."""
    return encode_hdlc_frame(encode_spinel_frame(command, tid=tid, nli=nli, prop=prop, value=value))


def decode_spinel_hdlc(frame: Buffer) -> SpinelFrame:
    """Decode an HDLC-Lite wire frame directly into `SpinelFrame`."""
    return decode_spinel_frame(decode_hdlc_frame(frame))


def encode_reset(
    reset_type: SpinelResetType | SupportsInt | None = None,
    *,
    tid: SupportsInt = 0,
    nli: SupportsInt = 0,
) -> bytes:
    """Encode an HDLC-Lite `SPINEL_CMD_RESET` (0x01) frame (`openthread-spinel-h` §3.31.2)."""
    return SpinelFrame.reset(reset_type, tid=tid, nli=nli).to_hdlc()


def encode_prop_get(prop: SupportsInt, *, tid: SupportsInt = 1, nli: SupportsInt = 0) -> bytes:
    """Encode an HDLC-Lite `PROP_VALUE_GET` frame."""
    return SpinelFrame.prop_get(prop, tid=tid, nli=nli).to_hdlc()


def encode_prop_set(
    prop: SupportsInt,
    value: Buffer = b"",
    *,
    tid: SupportsInt = 1,
    nli: SupportsInt = 0,
) -> bytes:
    """Encode an HDLC-Lite `PROP_VALUE_SET` frame."""
    return SpinelFrame.prop_set(prop, value, tid=tid, nli=nli).to_hdlc()


def decode_last_status(frame: SpinelFrame) -> int:
    """Decode the status packed uint from a `PROP_VALUE_IS(LAST_STATUS)` frame."""
    if frame.command != SpinelCommand.PROP_VALUE_IS or frame.prop != SpinelProperty.LAST_STATUS:
        raise SpinelFrameError(f"expected PROP_VALUE_IS(LAST_STATUS), got command={frame.command} prop={frame.prop!r}")

    status, pos = decode_spinel_uint(frame.value)
    if pos != len(frame.value):
        raise SpinelFrameError(f"unexpected trailing bytes in PROP_LAST_STATUS value ({len(frame.value) - pos})")

    return status


def decode_protocol_version(frame: SpinelFrame) -> tuple[int, int]:
    """Decode `(major, minor)` from a `PROP_VALUE_IS(PROTOCOL_VERSION)` frame."""
    if frame.command != SpinelCommand.PROP_VALUE_IS or frame.prop != SpinelProperty.PROTOCOL_VERSION:
        raise SpinelFrameError(
            f"expected PROP_VALUE_IS(PROTOCOL_VERSION), got command={frame.command} prop={frame.prop!r}"
        )

    major, pos = decode_spinel_uint(frame.value)
    minor, pos = decode_spinel_uint(frame.value, pos)
    if pos != len(frame.value):
        raise SpinelFrameError(f"unexpected trailing bytes in PROP_PROTOCOL_VERSION value ({len(frame.value) - pos})")

    return major, minor


def decode_ncp_version(payload: SpinelFrame | Buffer) -> str:
    """Decode a Spinel C-string `PROP_NCP_VERSION` payload (or `PROP_VALUE_IS(NCP_VERSION)` frame).

    Per Spinel `SPINEL_DATATYPE_UTF8_S`, decoding terminates at the first NUL byte.
    """
    if isinstance(payload, SpinelFrame):
        if payload.command != SpinelCommand.PROP_VALUE_IS or payload.prop != SpinelProperty.NCP_VERSION:
            raise SpinelFrameError(
                f"expected PROP_VALUE_IS(NCP_VERSION), got command={payload.command} prop={payload.prop!r}"
            )
        raw = payload.value
    else:
        raw = bytes(memoryview(payload).cast("B"))

    head = raw.split(b"\x00", 1)[0]
    try:
        return head.decode("utf-8")
    except UnicodeDecodeError as err:
        raise SpinelFrameError(f"invalid UTF-8 in NCP_VERSION string: {err}") from err
