# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.sbl (opcode-agnostic SBL framing and SiliconProfile boundary)."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

import wirespec
from wirespec import efr32, sbl


class _CustomOpcode:
    def __init__(self, value: int) -> None:
        self._value = value

    def __int__(self) -> int:
        return self._value


@dataclass(frozen=True)
class _CustomProfile:
    name: str
    flash_size: int
    page_size: int
    regions: tuple[sbl.MemoryRegion, ...]


def test_opcode_agnostic_framing_and_sync() -> None:
    assert wirespec.sbl is sbl
    assert sbl.encode_sync() == sbl.SBL_SYNC == b"\x55\x55"
    assert sbl.SBL_ACK == b"\x00\xcc"
    assert sbl.SBL_NACK == b"\x00\x33"
    assert sbl.SBL_MAX_DATA_BYTES == 252
    assert sbl.SBL_MAX_PACKET_SIZE == 255

    # Arbitrary opcodes, including 0x55, are framed uniformly without special-casing sync
    assert sbl.encode_packet(0x00) == b"\x03\x00\x00"
    assert sbl.encode_packet(0x55) == b"\x03\x55\x55"
    assert sbl.encode_packet(0xEE, b"\x01\x02") == b"\x05\xf1\xee\x01\x02"
    assert sbl.encode_packet(_CustomOpcode(0xFF), bytearray(b"\x10\x20")) == b"\x05\x2f\xff\x10\x20"
    assert sbl.encode_packet(0x24, memoryview(b"\x01\x02\x03")) == b"\x06\x2a\x24\x01\x02\x03"

    max_frame = sbl.encode_packet(0x24, b"\xaa" * sbl.SBL_MAX_DATA_BYTES)
    assert len(max_frame) == sbl.SBL_MAX_PACKET_SIZE
    assert max_frame[0] == sbl.SBL_MAX_PACKET_SIZE
    assert sbl.decode_packet(memoryview(max_frame)) == (
        b"\x24" + b"\xaa" * sbl.SBL_MAX_DATA_BYTES,
        sbl.SBL_MAX_PACKET_SIZE,
    )

    payload, consumed = sbl.decode_packet(bytearray(b"\x00\x00\x05\xf1\xee\x01\x02\x99"))
    assert payload == b"\xee\x01\x02"
    assert consumed == 7

    with pytest.raises(sbl.SblPacketError, match="bool"):
        sbl.encode_packet(True)
    with pytest.raises(sbl.SblPacketError, match="uint8"):
        sbl.encode_packet(-1)
    with pytest.raises(sbl.SblPacketError, match="uint8"):
        sbl.encode_packet(0x100)
    with pytest.raises(sbl.SblPacketError, match="too large"):
        sbl.encode_packet(0x24, b"\x00" * (sbl.SBL_MAX_DATA_BYTES + 1))

    for bad_buf in (b"", b"\x00\x00", b"\x03\x20", b"\x02\x20\x20", b"\x04\x20\x20", b"\x03\xff\x20"):
        with pytest.raises(sbl.SblPacketError):
            sbl.decode_packet(bad_buf)


def test_sbl_deframer_streaming_and_recovery() -> None:
    deframer = sbl.SblDeframer()
    f1 = sbl.encode_packet(0x23)
    f2 = sbl.encode_packet(0xEE, b"\x01\x02\x03")
    stream = b"\x00\x00" + f1 + b"\x00\x00\x00" + f2

    out: list[bytes] = []
    for idx in range(len(stream)):
        out.extend(deframer.feed(memoryview(stream)[idx : idx + 1]))
    assert out == [b"\x23", b"\xee\x01\x02\x03"]

    with pytest.raises(sbl.SblPacketError, match="size 2"):
        deframer.feed(b"\x00\x02\xaa")
    assert deframer.feed(f1) == [b"\x23"]

    bad_crc = bytes([3, 0xFF, 0x40])
    with pytest.raises(sbl.SblPacketError, match="checksum"):
        deframer.feed(bad_crc + f1)
    assert deframer.feed(b"") == [b"\x23"]

    assert deframer.feed(f2[:3]) == []
    deframer.reset()
    assert deframer.feed(f1) == [b"\x23"]


def test_sbl_deframer_preserves_prior_valid_frames_on_error() -> None:
    deframer = sbl.SblDeframer()
    f1 = sbl.encode_packet(0x23)
    f2 = sbl.encode_packet(0xEE, b"\x01\x02\x03")
    bad_crc = bytes([3, 0xFF, 0x40])

    assert deframer.feed(f1 + bad_crc + f2) == [b"\x23"]
    with pytest.raises(sbl.SblPacketError, match="checksum"):
        deframer.feed(b"")
    assert deframer.feed(b"") == [b"\xee\x01\x02\x03"]

    assert deframer.feed(f1 + b"\x00\x02\xaa") == [b"\x23"]
    with pytest.raises(sbl.SblPacketError, match="size 2"):
        deframer.feed(b"")


def test_sbl_deframer_handles_standalone_ack_and_nack() -> None:
    # SWCU185 §10.2.1 / §10.2.3.5: 00 CC (ACK) followed by 03 40 40 (GET_STATUS=SUCCESS)
    deframer = sbl.SblDeframer()
    assert deframer.feed(bytes.fromhex("00 CC 03 40 40")) == [b"\x40"]
    assert deframer.ack_count == 1
    assert deframer.nack_count == 0

    # 1-byte dripped stream with NACK + ACK + response packet
    deframer.reset()
    assert (deframer.ack_count, deframer.nack_count) == (0, 0)
    stream = bytes.fromhex("00 33 00 00 CC 03 40 40")
    out: list[bytes] = []
    for idx in range(len(stream)):
        out.extend(deframer.feed(stream[idx : idx + 1]))
    assert out == [b"\x40"]
    assert deframer.nack_count == 1
    assert deframer.ack_count == 1

    # Opt-out mode treats 0xCC as a raw 204-byte packet length (waits for remaining bytes)
    raw_deframer = sbl.SblDeframer(skip_ack_nack=False)
    assert raw_deframer.feed(bytes.fromhex("00 CC 03 40 40")) == []
    assert raw_deframer.ack_count == 0


def test_silicon_profile_and_memory_map_helpers() -> None:
    mem_map = wirespec.SiliconMemoryMap(
        name="TEST_MCU",
        flash_size=512 * 1024,
        page_size=4096,
        regions=(
            wirespec.MemoryRegion("flash", 0x00000000, 512 * 1024),
            wirespec.MemoryRegion("config", 0x4E000000, 0x800),
        ),
    )
    custom = _CustomProfile(
        name="CUSTOM_MCU",
        flash_size=256 * 1024,
        page_size=2048,
        regions=(sbl.MemoryRegion("flash", 0x08000000, 256 * 1024),),
    )

    assert isinstance(mem_map, wirespec.SiliconProfile)
    assert isinstance(custom, wirespec.SiliconProfile)
    assert isinstance(efr32.EFR32MG24, wirespec.SiliconProfile)
    assert efr32.EFR32MG24.regions == (sbl.MemoryRegion("flash", 0x08000000, 1024 * 1024),)

    flash_region = sbl.find_region(mem_map, 0x00000000, 512 * 1024)
    assert flash_region == sbl.MemoryRegion("flash", 0, 512 * 1024)
    assert flash_region is not None
    assert flash_region.end == 512 * 1024

    cfg_region = sbl.find_region(mem_map, 0x4E000100, 64)
    assert cfg_region == sbl.MemoryRegion("config", 0x4E000000, 0x800)
    assert sbl.find_region(mem_map, 0x00000000, 0) == flash_region
    assert sbl.find_region(mem_map, 512 * 1024, 0) is None
    assert sbl.find_region(mem_map, 512 * 1024 - 4, 8) is None

    assert sbl.contains_range(custom, 0x08000000, 256 * 1024) is True
    assert sbl.contains_range(custom, 0x08000000, 256 * 1024 + 1) is False
    assert sbl.contains_range(custom, 0x00000000, 4) is False

    with pytest.raises(sbl.SblError):
        sbl.find_region(custom, -1, 4)
    with pytest.raises(sbl.SblError):
        sbl.contains_range(custom, 0x08000000, -1)
