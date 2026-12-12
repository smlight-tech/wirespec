# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""XMODEM-CRC wire framing and Silicon Labs Gecko Bootloader UART menu parser.

References:
- Silicon Labs UG489 (Gecko Bootloader User's Guide for GSDK 4.0 and Higher):
  §1.3.1 Communication (UART XMODEM), §7.3.1 UART XMODEM Bootloader, §12.2 Error Codes.
- XMODEM-CRC specification (128-byte SOH blocks, CRC-16/XMODEM poly 0x1021, init 0x0000).
"""

from __future__ import annotations

import re
from collections.abc import Buffer, Iterator
from dataclasses import dataclass
from typing import Final

__all__ = [
    "GECKO_MENU_EBL_INFO",
    "GECKO_MENU_RUN",
    "GECKO_MENU_UPLOAD_GBL",
    "XMODEM_ACK",
    "XMODEM_BLOCK_SIZE",
    "XMODEM_C",
    "XMODEM_CAN",
    "XMODEM_EOT",
    "XMODEM_NAK",
    "XMODEM_PACKET_SIZE",
    "XMODEM_PAD",
    "XMODEM_SOH",
    "GeckoBanner",
    "GeckoUploadStatus",
    "XmodemCrcError",
    "XmodemError",
    "XmodemPacket",
    "XmodemPacketError",
    "decode_xmodem_packet",
    "encode_xmodem_packet",
    "has_gecko_prompt",
    "iter_xmodem_packets",
    "parse_gecko_banner",
    "parse_gecko_upload_status",
    "xmodem_crc16",
]

XMODEM_SOH: Final = 0x01
XMODEM_EOT: Final = 0x04
XMODEM_ACK: Final = 0x06
XMODEM_NAK: Final = 0x15
XMODEM_CAN: Final = 0x18
XMODEM_C: Final = 0x43
XMODEM_PAD: Final = 0x1A
XMODEM_BLOCK_SIZE: Final = 128
XMODEM_PACKET_SIZE: Final = 133

GECKO_MENU_UPLOAD_GBL: Final = b"1"
GECKO_MENU_RUN: Final = b"2"
GECKO_MENU_EBL_INFO: Final = b"3"

_GECKO_PROMPT: Final = "BL >"
_GECKO_BANNER_RE: Final = re.compile(r"Gecko Bootloader v(\d+(?:\.\d+)+(?:[-+][0-9A-Za-z._-]+)?)")
_GECKO_UPLOAD_STATUS_RE: Final = re.compile(
    r"Serial upload (complete|aborted)",
    re.IGNORECASE,
)
_GECKO_ERROR_CODE_RE: Final = re.compile(r"\b0x([0-9a-fA-F]+)\b")


class XmodemError(ValueError):
    """Base error for XMODEM-CRC wire framing."""


class XmodemPacketError(XmodemError):
    """Invalid or malformed XMODEM-CRC wire packet."""


class XmodemCrcError(XmodemPacketError):
    """CRC-16/XMODEM verification mismatch on a received packet."""


def _build_crc16_table() -> tuple[int, ...]:
    table: list[int] = []
    for index in range(256):
        crc = index << 8
        for _ in range(8):
            crc = (((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)) & 0xFFFF
        table.append(crc)
    return tuple(table)


_CRC16_TABLE: Final[tuple[int, ...]] = _build_crc16_table()


def xmodem_crc16(data: Buffer) -> int:
    """Compute CRC-16/XMODEM (poly 0x1021, init 0x0000, non-reflected, no final XOR)."""
    crc = 0x0000
    table = _CRC16_TABLE
    for byte in memoryview(data).cast("B"):
        crc = ((crc << 8) ^ table[((crc >> 8) ^ byte) & 0xFF]) & 0xFFFF
    return crc


def _validate_pad_byte(pad: int) -> int:
    if isinstance(pad, bool):
        raise XmodemPacketError("XMODEM pad byte must be an integer, got bool")
    if not 0 <= pad <= 0xFF:
        raise XmodemPacketError(f"XMODEM pad byte must fit in uint8, got {pad}")
    return pad


def encode_xmodem_packet(block_num: int, payload: Buffer, *, pad: int = XMODEM_PAD) -> bytes:
    """Encode a 133-byte XMODEM-CRC packet: [SOH, blk, ~blk & 0xFF, *128B_data, crc_hi, crc_lo]."""
    if isinstance(block_num, bool):
        raise XmodemPacketError("XMODEM block number must be an integer, got bool")
    if block_num < 0:
        raise XmodemPacketError(f"XMODEM block number must be non-negative, got {block_num}")

    pad_byte = _validate_pad_byte(pad)
    payload_view = memoryview(payload).cast("B")
    payload_len = len(payload_view)
    if payload_len > XMODEM_BLOCK_SIZE:
        raise XmodemPacketError(f"XMODEM payload too large: {payload_len} bytes (max {XMODEM_BLOCK_SIZE})")

    if payload_len == XMODEM_BLOCK_SIZE:
        block_data = bytes(payload_view)
    else:
        block_data = bytes(payload_view) + bytes([pad_byte]) * (XMODEM_BLOCK_SIZE - payload_len)

    blk = block_num & 0xFF
    inv = (~blk) & 0xFF
    crc = xmodem_crc16(block_data)
    return bytes([XMODEM_SOH, blk, inv]) + block_data + bytes([(crc >> 8) & 0xFF, crc & 0xFF])


@dataclass(frozen=True)
class XmodemPacket:
    """Decoded 128-byte XMODEM-CRC data packet."""

    block_num: int
    data: bytes


def decode_xmodem_packet(raw: Buffer) -> XmodemPacket:
    """Decode and validate a 133-byte XMODEM-CRC packet."""
    mv = memoryview(raw).cast("B")
    if len(mv) != XMODEM_PACKET_SIZE:
        raise XmodemPacketError(f"invalid XMODEM packet length: expected {XMODEM_PACKET_SIZE} bytes, got {len(mv)}")

    if mv[0] != XMODEM_SOH:
        raise XmodemPacketError(f"invalid XMODEM start byte: expected 0x{XMODEM_SOH:02X}, got 0x{mv[0]:02X}")

    blk = mv[1]
    inv = mv[2]
    if (blk + inv) != 0xFF:
        raise XmodemPacketError(f"XMODEM block number complement mismatch: blk=0x{blk:02X}, inv=0x{inv:02X}")

    data = bytes(mv[3 : 3 + XMODEM_BLOCK_SIZE])
    wire_crc = (mv[3 + XMODEM_BLOCK_SIZE] << 8) | mv[4 + XMODEM_BLOCK_SIZE]
    expected_crc = xmodem_crc16(data)
    if wire_crc != expected_crc:
        raise XmodemCrcError(
            f"XMODEM CRC-16 mismatch on block {blk}: expected 0x{expected_crc:04X}, got 0x{wire_crc:04X}"
        )

    return XmodemPacket(block_num=blk, data=data)


def iter_xmodem_packets(data: Buffer, *, pad: int = XMODEM_PAD) -> Iterator[tuple[int, bytes]]:
    """Yield (block_num_u8, packet_bytes) for data starting at block 1, wrapping 255 -> 0 -> 1."""
    pad_byte = _validate_pad_byte(pad)
    mv = memoryview(data).cast("B")

    def _generate() -> Iterator[tuple[int, bytes]]:
        block_num = 1
        for offset in range(0, len(mv), XMODEM_BLOCK_SIZE):
            blk = block_num & 0xFF
            yield (
                blk,
                encode_xmodem_packet(
                    blk,
                    mv[offset : offset + XMODEM_BLOCK_SIZE],
                    pad=pad_byte,
                ),
            )
            block_num = (block_num + 1) & 0xFF

    return _generate()


def _as_text(text: str | Buffer) -> str:
    if isinstance(text, str):
        return text
    return bytes(memoryview(text).cast("B")).decode("utf-8", errors="replace")


@dataclass(frozen=True)
class GeckoBanner:
    """Parsed Silicon Labs Gecko Bootloader UART banner."""

    version: str
    raw: str


def parse_gecko_banner(text: str | Buffer) -> GeckoBanner | None:
    """Extract the Gecko Bootloader version banner from UART text, or None if absent."""
    decoded = _as_text(text)
    match = _GECKO_BANNER_RE.search(decoded)
    if match is None:
        return None
    return GeckoBanner(version=match.group(1), raw=match.group(0))


def has_gecko_prompt(text: str | Buffer) -> bool:
    """Return True when the Gecko Bootloader 'BL >' menu prompt is present."""
    return _GECKO_PROMPT in _as_text(text)


@dataclass(frozen=True)
class GeckoUploadStatus:
    """Parsed Silicon Labs Gecko Bootloader XMODEM upload completion or abort status."""

    complete: bool
    aborted: bool
    error_code: int | None
    raw: str


def parse_gecko_upload_status(text: str | Buffer) -> GeckoUploadStatus | None:
    """Parse 'Serial upload complete' or 'Serial upload aborted' (with optional 0x... error code)."""
    decoded = _as_text(text)
    matches = list(_GECKO_UPLOAD_STATUS_RE.finditer(decoded))
    if not matches:
        return None

    last_match = matches[-1]
    kind = last_match.group(1).lower()
    if kind == "complete":
        return GeckoUploadStatus(
            complete=True,
            aborted=False,
            error_code=None,
            raw=last_match.group(0),
        )

    tail = decoded[last_match.end() :]
    prompt_idx = tail.find(_GECKO_PROMPT)
    if prompt_idx != -1:
        tail = tail[:prompt_idx]

    err_match = _GECKO_ERROR_CODE_RE.search(tail)
    if err_match is not None:
        error_code: int | None = int(err_match.group(1), 16)
        line_end = tail.find("\n", err_match.end())
        raw_end = last_match.end() + (len(tail) if line_end == -1 else line_end)
        raw = decoded[last_match.start() : raw_end].strip()
    else:
        error_code = None
        raw = last_match.group(0)

    return GeckoUploadStatus(
        complete=False,
        aborted=True,
        error_code=error_code,
        raw=raw,
    )
