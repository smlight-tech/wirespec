# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Silicon Labs UG101 ASHv2 UART wire framing codec (UG101 §2-§4, §6)."""

from __future__ import annotations

from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, SupportsInt

__all__ = [
    "ASH_CAN",
    "ASH_CRC16_INIT",
    "ASH_CRC16_POLY",
    "ASH_ESC",
    "ASH_ESCAPE_XOR",
    "ASH_FLAG",
    "ASH_MAX_DATA_LEN",
    "ASH_MAX_FRAME_BODY_LEN",
    "ASH_MIN_DATA_LEN",
    "ASH_RAND_FEEDBACK",
    "ASH_RAND_SEED",
    "ASH_RESERVED_BYTES",
    "ASH_SUB",
    "ASH_VERSION",
    "ASH_WAKE",
    "ASH_XOFF",
    "ASH_XON",
    "AshCrcError",
    "AshDeframer",
    "AshError",
    "AshFrame",
    "AshFrameError",
    "AshFrameType",
    "AshResetCode",
    "ash_crc16",
    "ash_randomize",
    "ash_stuff",
    "ash_unstuff",
    "decode_ash_frame",
    "encode_ack",
    "encode_data",
    "encode_error",
    "encode_nak",
    "encode_rst",
    "encode_rstack",
]

# UG101 §4.2 Table 4.2 — Reserved Bytes and Byte Stuffing.
# Note (UG101 §4.2): Substitute (0x18) and Cancel (0x1A) are intentionally
# swapped relative to the ASCII CAN (0x18) and SUB (0x1A) control characters.
ASH_FLAG: Final = 0x7E
ASH_ESC: Final = 0x7D
ASH_XON: Final = 0x11
ASH_XOFF: Final = 0x13
ASH_SUB: Final = 0x18
ASH_CAN: Final = 0x1A
ASH_ESCAPE_XOR: Final = 0x20
ASH_WAKE: Final = 0xFF

ASH_RESERVED_BYTES: Final[frozenset[int]] = frozenset(
    {
        ASH_FLAG,
        ASH_ESC,
        ASH_XON,
        ASH_XOFF,
        ASH_SUB,
        ASH_CAN,
    }
)

# UG101 §3.2, §3.3 — ASH protocol version 2.
ASH_VERSION: Final = 0x02

# UG101 §2.3 — CRC-CCITT (g(x) = x^16 + x^12 + x^5 + 1), init 0xFFFF, big-endian on wire.
ASH_CRC16_POLY: Final = 0x1021
ASH_CRC16_INIT: Final = 0xFFFF

# UG101 §4.3 — Data Randomization 8-bit LFSR parameters.
ASH_RAND_SEED: Final = 0x42
ASH_RAND_FEEDBACK: Final = 0xB8

# UG101 §2.1 Table 2.1, §2.5 — Frame and Data Field length bounds.
ASH_MIN_DATA_LEN: Final = 3
ASH_MAX_DATA_LEN: Final = 128
# Maximum unstuffed frame body before trailing Flag Byte: Control (1) + Data (128) + CRC (2).
ASH_MAX_FRAME_BODY_LEN: Final = 1 + ASH_MAX_DATA_LEN + 2


def _build_crc16_ccitt_table() -> tuple[int, ...]:
    table: list[int] = []
    for index in range(256):
        crc = index << 8
        for _ in range(8):
            crc = (((crc << 1) ^ ASH_CRC16_POLY) if (crc & 0x8000) else (crc << 1)) & 0xFFFF
        table.append(crc)
    return tuple(table)


_CRC16_CCITT_TABLE: Final[tuple[int, ...]] = _build_crc16_ccitt_table()


class AshError(ValueError):
    """Base error for Silicon Labs UG101 ASHv2 wire framing."""


class AshFrameError(AshError):
    """Invalid or malformed ASHv2 wire frame or parameter."""


class AshCrcError(AshFrameError):
    """ASHv2 CRC-16-CCITT verification failure (UG101 §2.3)."""


class AshFrameType(IntEnum):
    """ASHv2 frame types and base Control Byte values (UG101 §2.1 Table 2.1)."""

    DATA = 0x00
    ACK = 0x80
    NAK = 0xA0
    RST = 0xC0
    RSTACK = 0xC1
    ERROR = 0xC2


class AshResetCode(IntEnum):
    """ASHv2 RSTACK Reset Codes and ERROR Error Codes (UG101 §6 Table 6)."""

    UNKNOWN = 0x00
    EXTERNAL = 0x01
    POWER_ON = 0x02
    WATCHDOG = 0x03
    ASSERT = 0x06
    BOOTLOADER = 0x09
    SOFTWARE = 0x0B
    EXCEEDED_MAX_ACK_TIMEOUT = 0x51
    CHIP_SPECIFIC_BASE = 0x80


@dataclass(frozen=True, slots=True)
class AshFrame:
    """Decoded Silicon Labs UG101 ASHv2 frame (UG101 §2, §3).

    For `DATA` frames, `data` is the derandomized EZSP payload (UG101 §4.3).
    For `RSTACK` and `ERROR` frames, `data` is the 2-byte `[version, code]` payload (UG101 §3.2, §3.3).
    For `RST`, `ACK`, and `NAK` frames, `data` is empty (UG101 §2.5).
    """

    frame_type: AshFrameType
    control: int
    data: bytes = b""
    frm_num: int | None = None
    ack_num: int | None = None
    re_tx: bool = False
    n_rdy: bool = False


def _require_uint(value: SupportsInt, name: str, max_value: int) -> int:
    if isinstance(value, bool):
        raise AshFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= max_value:
        raise AshFrameError(f"{name} out of range 0..={max_value}: {num}")

    return num


def ash_crc16(data: Buffer) -> int:
    """Compute big-endian CRC-16-CCITT (poly `0x1021`, init `0xFFFF`, no final XOR; UG101 §2.3)."""
    crc = ASH_CRC16_INIT
    table = _CRC16_CCITT_TABLE
    for byte in memoryview(data).cast("B"):
        crc = ((crc << 8) & 0xFFFF) ^ table[((crc >> 8) ^ byte) & 0xFF]
    return crc


def ash_randomize(data: Buffer) -> bytes:
    """XOR `data` with the UG101 §4.3 pseudo-random LFSR sequence (seed `0x42`, feedback `0xB8`).

    Because XOR is self-inverse, this function performs both DATA randomization and derandomization.
    """
    view = memoryview(data).cast("B")
    out = bytearray(len(view))
    rand = ASH_RAND_SEED
    for idx, byte in enumerate(view):
        out[idx] = byte ^ rand
        if rand & 1:
            rand = (rand >> 1) ^ ASH_RAND_FEEDBACK
        else:
            rand >>= 1
    return bytes(out)


def ash_stuff(data: Buffer) -> bytes:
    """Byte-stuff `ASH_RESERVED_BYTES` with `0x7D` followed by `byte ^ 0x20` (UG101 §4.2)."""
    out = bytearray()
    for byte in memoryview(data).cast("B"):
        if byte in ASH_RESERVED_BYTES:
            out.append(ASH_ESC)
            out.append(byte ^ ASH_ESCAPE_XOR)
        else:
            out.append(byte)
    return bytes(out)


def ash_unstuff(data: Buffer) -> bytes:
    """Reverse UG101 §4.2 byte stuffing on a frame body (excluding Flag/Cancel/Substitute framing)."""
    out = bytearray()
    in_escape = False

    for byte in memoryview(data).cast("B"):
        if in_escape:
            if byte in ASH_RESERVED_BYTES:
                raise AshFrameError(f"reserved byte 0x{byte:02X} immediately after 0x7D escape")
            in_escape = False
            out.append(byte ^ ASH_ESCAPE_XOR)
            continue

        if byte == ASH_ESC:
            in_escape = True
            continue

        if byte in ASH_RESERVED_BYTES:
            raise AshFrameError(f"unescaped reserved byte 0x{byte:02X} in stuffed ASH frame")

        out.append(byte)

    if in_escape:
        raise AshFrameError("dangling 0x7D escape byte at end of ASH frame")

    return bytes(out)


def _encode_wire_frame(control: int, payload: bytes = b"", *, cancel: bool = False) -> bytes:
    body = bytes((control,)) + payload
    crc = ash_crc16(body)
    unstuffed = body + bytes(((crc >> 8) & 0xFF, crc & 0xFF))
    stuffed = ash_stuff(unstuffed)
    if cancel:
        return bytes((ASH_CAN,)) + stuffed + bytes((ASH_FLAG,))
    return stuffed + bytes((ASH_FLAG,))


def encode_rst(*, cancel: bool = True) -> bytes:
    """Encode an ASHv2 `RST` frame (UG101 §3.1, §4.2).

    With `cancel=True` (default per UG101 §4.2), prepends `0x1A` Cancel Byte to clear link startup noise:
    `1A C0 38 BC 7E`. With `cancel=False`, emits the bare frame `C0 38 BC 7E` (UG101 §3.1).
    """
    return _encode_wire_frame(AshFrameType.RST, cancel=cancel)


def encode_rstack(
    version: SupportsInt = ASH_VERSION,
    reset_code: SupportsInt = AshResetCode.SOFTWARE,
    *,
    cancel: bool = False,
) -> bytes:
    """Encode an ASHv2 `RSTACK(version, reset_code)` frame (UG101 §3.2, §4.2)."""
    ver = _require_uint(version, "version", 0xFF)
    code = _require_uint(reset_code, "reset_code", 0xFF)
    return _encode_wire_frame(AshFrameType.RSTACK, bytes((ver, code)), cancel=cancel)


def encode_error(
    version: SupportsInt = ASH_VERSION,
    error_code: SupportsInt = AshResetCode.UNKNOWN,
) -> bytes:
    """Encode an ASHv2 `ERROR(version, error_code)` frame (UG101 §3.3)."""
    ver = _require_uint(version, "version", 0xFF)
    code = _require_uint(error_code, "error_code", 0xFF)
    return _encode_wire_frame(AshFrameType.ERROR, bytes((ver, code)))


def encode_data(
    ezsp_payload: Buffer,
    *,
    frm_num: SupportsInt = 0,
    ack_num: SupportsInt = 0,
    re_tx: bool = False,
) -> bytes:
    """Encode an ASHv2 `DATA(frm_num, ack_num, re_tx)` frame with LFSR randomization (UG101 §3.4, §4.1, §4.3)."""
    frm = _require_uint(frm_num, "frm_num", 0x07)
    ack = _require_uint(ack_num, "ack_num", 0x07)
    if not isinstance(re_tx, bool):
        raise AshFrameError(f"re_tx must be a bool, got {type(re_tx).__name__}")

    view = memoryview(ezsp_payload).cast("B")
    payload_len = len(view)
    if not ASH_MIN_DATA_LEN <= payload_len <= ASH_MAX_DATA_LEN:
        raise AshFrameError(
            f"ASH DATA payload length {payload_len} out of range {ASH_MIN_DATA_LEN}..={ASH_MAX_DATA_LEN}"
        )

    control = (frm << 4) | (0x08 if re_tx else 0x00) | ack
    randomized = ash_randomize(view)
    return _encode_wire_frame(control, randomized)


def encode_ack(ack_num: SupportsInt, *, n_rdy: bool = False) -> bytes:
    """Encode an ASHv2 `ACK(ack_num)+/-` frame (UG101 §3.5)."""
    ack = _require_uint(ack_num, "ack_num", 0x07)
    if not isinstance(n_rdy, bool):
        raise AshFrameError(f"n_rdy must be a bool, got {type(n_rdy).__name__}")

    control = AshFrameType.ACK | (0x08 if n_rdy else 0x00) | ack
    return _encode_wire_frame(control)


def encode_nak(ack_num: SupportsInt, *, n_rdy: bool = False) -> bytes:
    """Encode an ASHv2 `NAK(ack_num)+/-` frame (UG101 §3.6)."""
    ack = _require_uint(ack_num, "ack_num", 0x07)
    if not isinstance(n_rdy, bool):
        raise AshFrameError(f"n_rdy must be a bool, got {type(n_rdy).__name__}")

    control = AshFrameType.NAK | (0x08 if n_rdy else 0x00) | ack
    return _encode_wire_frame(control)


def _decode_unstuffed_body(raw: bytes) -> AshFrame:
    """Validate CRC-16, Control Byte, Data Field length, and decode an unstuffed `[control, *data, crc_hi, crc_lo]`."""
    raw_len = len(raw)
    if raw_len < 3:
        raise AshFrameError(f"ASH frame too short: {raw_len} bytes (need >= 3)")
    if raw_len > ASH_MAX_FRAME_BODY_LEN:
        raise AshFrameError(f"ASH frame exceeds maximum {ASH_MAX_FRAME_BODY_LEN} unstuffed bytes: {raw_len}")

    payload_with_ctrl = raw[:-2]
    expected_crc = ash_crc16(payload_with_ctrl)
    actual_crc = (raw[-2] << 8) | raw[-1]
    if actual_crc != expected_crc:
        raise AshCrcError(f"ASH CRC-16 mismatch: expected 0x{expected_crc:04X}, got 0x{actual_crc:04X}")

    control = raw[0]
    data_field = raw[1:-2]
    data_len = len(data_field)

    # UG101 §2.1 Table 2.1 — Control Byte bitfields.
    if (control & 0x80) == 0:
        if not ASH_MIN_DATA_LEN <= data_len <= ASH_MAX_DATA_LEN:
            raise AshFrameError(
                f"ASH DATA payload length {data_len} out of range {ASH_MIN_DATA_LEN}..={ASH_MAX_DATA_LEN}"
            )
        return AshFrame(
            frame_type=AshFrameType.DATA,
            control=control,
            data=ash_randomize(data_field),
            frm_num=(control >> 4) & 0x07,
            ack_num=control & 0x07,
            re_tx=bool(control & 0x08),
            n_rdy=False,
        )

    if (control & 0xE0) == AshFrameType.ACK:
        if data_len != 0:
            raise AshFrameError(f"ASH ACK frame must have empty data field, got {data_len} bytes")
        return AshFrame(
            frame_type=AshFrameType.ACK,
            control=control,
            data=b"",
            frm_num=None,
            ack_num=control & 0x07,
            re_tx=False,
            n_rdy=bool(control & 0x08),
        )

    if (control & 0xE0) == AshFrameType.NAK:
        if data_len != 0:
            raise AshFrameError(f"ASH NAK frame must have empty data field, got {data_len} bytes")
        return AshFrame(
            frame_type=AshFrameType.NAK,
            control=control,
            data=b"",
            frm_num=None,
            ack_num=control & 0x07,
            re_tx=False,
            n_rdy=bool(control & 0x08),
        )

    if control == AshFrameType.RST:
        if data_len != 0:
            raise AshFrameError(f"ASH RST frame must have empty data field, got {data_len} bytes")
        return AshFrame(frame_type=AshFrameType.RST, control=control)

    if control == AshFrameType.RSTACK:
        if data_len != 2:
            raise AshFrameError(f"ASH RSTACK frame must have 2-byte data field, got {data_len} bytes")
        return AshFrame(frame_type=AshFrameType.RSTACK, control=control, data=data_field)

    if control == AshFrameType.ERROR:
        if data_len != 2:
            raise AshFrameError(f"ASH ERROR frame must have 2-byte data field, got {data_len} bytes")
        return AshFrame(frame_type=AshFrameType.ERROR, control=control, data=data_field)

    raise AshFrameError(f"invalid ASH control byte: 0x{control:02X}")


def decode_ash_frame(raw_frame: Buffer) -> AshFrame:
    """Decode and CRC-verify one stuffed ASHv2 wire frame, with or without Flag/Cancel delimiters (UG101 §2-§4)."""
    mv = memoryview(raw_frame).cast("B")
    start = 0
    end = len(mv)

    # Strip optional leading Flag (0x7E) or Cancel (0x1A) bytes (e.g. `1A C0 38 BC 7E`).
    while start < end and mv[start] in (ASH_FLAG, ASH_CAN):
        start += 1

    # Strip optional single trailing Flag byte (0x7E).
    if end > start and mv[end - 1] == ASH_FLAG:
        end -= 1

    if start >= end:
        raise AshFrameError("empty ASH frame")

    unstuffed = ash_unstuff(mv[start:end])
    return _decode_unstuffed_body(unstuffed)


class AshDeframer:
    """Bounded streaming deframer for Silicon Labs UG101 ASHv2 UART frames (UG101 §4.2, §4.4).

    Handles:
    - `0x7E` (`ASH_FLAG`): frame terminator; consecutive flags are ignored (UG101 §2.4).
    - `0x1A` (`ASH_CAN`): Cancel Byte; discards bytes since previous Flag Byte (UG101 §4.2).
    - `0x18` (`ASH_SUB`): Substitute Byte; discards current partial frame and all subsequent
      bytes until the next `0x7E` Flag Byte (or `0x1A` Cancel Byte) (UG101 §4.2, §4.4).
    - `0x11`/`0x13` (`ASH_XON`/`ASH_XOFF`): ignored anywhere in the stream (UG101 §4.2).
    - `0xFF` (`ASH_WAKE`): ignored when received between frames (UG101 §4.2).
    - `0x7D` (`ASH_ESC`): unstuffs the following non-reserved byte by XOR `0x20` (UG101 §4.2).
    """

    def __init__(self) -> None:
        self._buf = bytearray()
        self._in_escape = False
        self._discard_until_flag = False
        self.dropped_frames: int = 0

    def reset(self) -> None:
        """Clear partial frame state and reset `dropped_frames`."""
        self._buf.clear()
        self._in_escape = False
        self._discard_until_flag = False
        self.dropped_frames = 0

    def feed(self, data: Buffer) -> list[AshFrame]:
        """Feed incoming UART bytes and return all valid decoded `AshFrame` instances."""
        frames: list[AshFrame] = []
        buf = self._buf

        for byte in memoryview(data).cast("B"):
            # XON/XOFF flow control bytes are ignored anywhere in the UART stream (UG101 §4.2).
            if byte in (ASH_XON, ASH_XOFF):
                continue

            if byte == ASH_FLAG:
                was_discard = self._discard_until_flag
                was_escape = self._in_escape
                self._discard_until_flag = False
                self._in_escape = False

                if was_discard or was_escape:
                    buf.clear()
                    self.dropped_frames += 1
                    continue

                if not buf:
                    # Consecutive or leading Flag Bytes are ignored (UG101 §2.4).
                    continue

                raw = bytes(buf)
                buf.clear()
                try:
                    frames.append(_decode_unstuffed_body(raw))
                except AshError:
                    self.dropped_frames += 1
                continue

            if byte == ASH_CAN:
                # Cancel Byte discards data received since the previous Flag Byte (UG101 §4.2).
                # Does not discard bytes *after* CAN so `1A <RST>` / `1A <RSTACK>` succeeds.
                if buf or self._in_escape or self._discard_until_flag:
                    buf.clear()
                    self._in_escape = False
                    self._discard_until_flag = False
                    self.dropped_frames += 1
                continue

            if byte == ASH_SUB:
                # Substitute Byte discards current frame and all bytes until next Flag Byte (UG101 §4.2, §4.4).
                buf.clear()
                self._in_escape = False
                self._discard_until_flag = True
                continue

            if self._discard_until_flag:
                continue

            if byte == ASH_ESC:
                # Per UG101 §4.2, if an Escape Byte is followed by a reserved byte (including 0x7D),
                # the earlier Escape Byte has no effect; leaving _in_escape=True treats the new 0x7D as active.
                self._in_escape = True
                continue

            if self._in_escape:
                self._in_escape = False
                decoded = byte ^ ASH_ESCAPE_XOR
            else:
                if not buf and byte == ASH_WAKE:
                    # Inter-frame 0xFF wake / callback-pending byte (UG101 §4.2).
                    continue
                decoded = byte

            if len(buf) >= ASH_MAX_FRAME_BODY_LEN:
                buf.clear()
                self._discard_until_flag = True
            else:
                buf.append(decoded)

        return frames
