# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Opcode-agnostic Serial Bootloader (SBL) wire framing and silicon memory profiles."""

from __future__ import annotations

from collections.abc import Buffer
from dataclasses import dataclass
from typing import Final, Protocol, SupportsInt, runtime_checkable

__all__ = [
    "SBL_ACK",
    "SBL_MAX_DATA_BYTES",
    "SBL_MAX_PACKET_SIZE",
    "SBL_NACK",
    "SBL_SYNC",
    "MemoryRegion",
    "SblDeframer",
    "SblError",
    "SblPacketError",
    "SiliconMemoryMap",
    "SiliconProfile",
    "contains_range",
    "decode_packet",
    "encode_packet",
    "encode_sync",
    "find_region",
    "sbl_checksum",
]

SBL_SYNC: Final = b"\x55\x55"
SBL_ACK: Final = b"\x00\xcc"
SBL_NACK: Final = b"\x00\x33"

SBL_MAX_DATA_BYTES: Final = 252
SBL_MAX_PACKET_SIZE: Final = 255


class SblError(ValueError):
    """Base error for Serial Bootloader framing and silicon memory maps."""


class SblPacketError(SblError):
    """Invalid or malformed SBL wire frame."""


def sbl_checksum(payload: Buffer) -> int:
    """Compute the 8-bit modulo-256 SBL checksum over a packet body."""
    return sum(memoryview(payload).cast("B")) & 0xFF


def encode_sync() -> bytes:
    """Return the 2-byte SBL autobaud synchronization sequence."""
    return SBL_SYNC


def encode_packet(cmd: SupportsInt, payload: Buffer = b"") -> bytes:
    """Encode an opcode-agnostic SBL frame: [size, checksum, opcode, *payload]."""
    if isinstance(cmd, bool):
        raise SblPacketError("SBL command opcode must be an integer, got bool")

    opcode = int(cmd)
    if not 0 <= opcode <= 0xFF:
        raise SblPacketError(f"SBL command opcode must fit in uint8, got {opcode}")

    payload_view = memoryview(payload).cast("B")
    if len(payload_view) > SBL_MAX_DATA_BYTES:
        raise SblPacketError(f"SBL payload too large: {len(payload_view)} bytes (max {SBL_MAX_DATA_BYTES})")

    body = bytes([opcode]) + bytes(payload_view)
    size = len(body) + 2

    return bytes([size, sbl_checksum(body)]) + body


def decode_packet(buf: Buffer) -> tuple[bytes, int]:
    """Decode one SBL frame from buf, skipping leading 0x00 filler bytes.

    Returns (payload, consumed_bytes).
    """
    mv = memoryview(buf).cast("B")
    idx = 0
    buf_len = len(mv)
    while idx < buf_len and mv[idx] == 0x00:
        idx += 1

    if buf_len - idx < 2:
        raise SblPacketError("incomplete SBL packet header")

    size = mv[idx]
    checksum = mv[idx + 1]
    if size < 3:
        raise SblPacketError(f"invalid SBL packet size {size} (must be >= 3)")
    if buf_len - idx < size:
        raise SblPacketError(f"incomplete SBL packet: need {size} bytes, have {buf_len - idx}")

    payload = bytes(mv[idx + 2 : idx + size])
    expected = sbl_checksum(payload)
    if checksum != expected:
        raise SblPacketError(f"SBL checksum mismatch: expected 0x{expected:02X}, got 0x{checksum:02X}")

    return payload, idx + size


class SblDeframer:
    """Stateful incremental deframer for SBL wire packets.

    When ``skip_ack_nack`` is ``True`` (the default), standalone bootloader ACK
    (``0x00 0xCC``) and NACK (``0x00 0x33``) responses per SWCU185 §10.2.1 /
    §10.2.3.5 are consumed and counted in :attr:`ack_count` / :attr:`nack_count`
    instead of being misinterpreted as 204-byte / 51-byte packet lengths.
    """

    def __init__(self, *, skip_ack_nack: bool = True) -> None:
        self._buf = bytearray()
        self._skip_ack_nack = skip_ack_nack
        self._saw_zero = False
        self.ack_count: int = 0
        self.nack_count: int = 0

    def reset(self) -> None:
        """Clear any buffered partial frame bytes and ACK/NACK counters."""
        self._buf.clear()
        self._saw_zero = False
        self.ack_count = 0
        self.nack_count = 0

    def feed(self, data: Buffer) -> list[bytes]:
        """Append incoming wire bytes and return all decoded valid payloads."""
        self._buf.extend(memoryview(data).cast("B"))
        frames: list[bytes] = []

        while True:
            lead = 0
            buf_len = len(self._buf)
            while lead < buf_len and self._buf[lead] == 0x00:
                lead += 1
            if lead:
                del self._buf[:lead]
                self._saw_zero = True

            if not self._buf:
                break

            if self._skip_ack_nack and self._saw_zero:
                first = self._buf[0]
                if first == SBL_ACK[1]:
                    del self._buf[0]
                    self._saw_zero = False
                    self.ack_count += 1
                    continue
                if first == SBL_NACK[1]:
                    del self._buf[0]
                    self._saw_zero = False
                    self.nack_count += 1
                    continue

            if len(self._buf) < 2:
                break

            self._saw_zero = False
            size = self._buf[0]
            if size < 3:
                if frames:
                    break
                self._buf.clear()
                raise SblPacketError(f"invalid SBL packet size {size} (must be >= 3)")

            if len(self._buf) < size:
                break

            checksum = self._buf[1]
            payload = bytes(self._buf[2:size])
            expected = sbl_checksum(payload)
            if checksum != expected:
                if frames:
                    break
                del self._buf[:size]
                raise SblPacketError(f"SBL checksum mismatch: expected 0x{expected:02X}, got 0x{checksum:02X}")

            del self._buf[:size]
            frames.append(payload)

        return frames


@dataclass(frozen=True)
class MemoryRegion:
    """Named contiguous memory region within a silicon memory map."""

    name: str
    address: int
    size: int

    @property
    def end(self) -> int:
        return self.address + self.size


@runtime_checkable
class SiliconProfile(Protocol):
    """Extensible silicon memory-map interface implemented by chip specs."""

    @property
    def name(self) -> str: ...

    @property
    def flash_size(self) -> int: ...

    @property
    def page_size(self) -> int: ...

    @property
    def regions(self) -> tuple[MemoryRegion, ...]: ...


@dataclass(frozen=True)
class SiliconMemoryMap:
    """Concrete standalone silicon memory-map profile."""

    name: str
    flash_size: int
    page_size: int
    regions: tuple[MemoryRegion, ...]
    max_data_bytes: int = SBL_MAX_DATA_BYTES


def find_region(profile: SiliconProfile, address: int, size: int = 1) -> MemoryRegion | None:
    """Return the first memory region in profile containing [address, address + size), or None."""
    if address < 0 or size < 0:
        raise SblError(f"address and size must be non-negative (got address={address}, size={size})")

    end = address + size
    for region in profile.regions:
        if size == 0:
            if region.address <= address < region.end:
                return region
        elif region.address <= address and end <= region.end:
            return region

    return None


def contains_range(profile: SiliconProfile, address: int, size: int) -> bool:
    """Return True when [address, address + size) lies within a single region of profile."""
    return find_region(profile, address, size) is not None
