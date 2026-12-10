# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Espressif ESP-IDF binary partition tables, otadata state machine, and app metadata.

Derived from public ESP-IDF partition table, bootloader OTA selection, and
esp_app_desc_t specifications.
"""

from __future__ import annotations

import hashlib
import itertools
import struct
import zlib
from collections.abc import Buffer
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Final

__all__ = [
    "APP_DESC_MAGIC",
    "APP_DESC_OFFSET",
    "BOOTLOADER_DESC_MAGIC",
    "CONFIRMED_OTA_STATES",
    "ENTRY_MAGIC",
    "ENTRY_SIZE",
    "ERASED_SEQ",
    "ESP_IMAGE_MAGIC",
    "MD5_MAGIC",
    "PARTITION_TABLE_OFFSET",
    "PARTITION_TABLE_SIZE",
    "SECTOR_SIZE",
    "UNCONFIRMED_OTA_STATES",
    "AppDescSpecError",
    "AppDescription",
    "AppSubtype",
    "DataSubtype",
    "EspSpecError",
    "OtaDataSpecError",
    "OtaEntry",
    "OtaState",
    "Partition",
    "PartitionTable",
    "PartitionTableSpecError",
    "PartitionType",
    "confirmed_ota_entries",
    "otadata_crc",
    "parse_app_description",
    "parse_partition_table",
    "running_slot",
    "select_slot",
    "target_slot",
    "valid_ota_entries",
]

PARTITION_TABLE_OFFSET: Final = 0x8000
PARTITION_TABLE_SIZE: Final = 0xC00
ENTRY_SIZE: Final = 32
ENTRY_MAGIC: Final = 0x50AA
MD5_MAGIC: Final = 0xEBEB
SECTOR_SIZE: Final = 0x1000

_PART_ENTRY: Final = struct.Struct("<HBBII16sI")

ERASED_SEQ: Final = 0xFFFFFFFF

_OTA_ENTRY: Final = struct.Struct("<I20sII")
_U32_LE: Final = struct.Struct("<I")

ESP_IMAGE_MAGIC: Final = 0xE9
APP_DESC_OFFSET: Final = 0x20
APP_DESC_MAGIC: Final = 0xABCD5432
BOOTLOADER_DESC_MAGIC: Final = 0x50


class EspSpecError(ValueError):
    """Base error for ESP-IDF binary layout and metadata specifications."""


class PartitionTableSpecError(EspSpecError):
    """Invalid or inconsistent ESP-IDF binary partition table."""


class OtaDataSpecError(EspSpecError):
    """Invalid otadata buffer or OTA slot selection failure."""


class AppDescSpecError(EspSpecError):
    """Invalid ESP-IDF application descriptor header."""


class PartitionType(IntEnum):
    """ESP-IDF partition table entry types."""

    APP = 0x00
    DATA = 0x01


class AppSubtype(IntEnum):
    """ESP-IDF application partition subtypes."""

    FACTORY = 0x00

    OTA_0 = 0x10
    OTA_1 = 0x11
    OTA_2 = 0x12
    OTA_3 = 0x13
    OTA_4 = 0x14
    OTA_5 = 0x15
    OTA_6 = 0x16
    OTA_7 = 0x17
    OTA_8 = 0x18
    OTA_9 = 0x19
    OTA_10 = 0x1A
    OTA_11 = 0x1B
    OTA_12 = 0x1C
    OTA_13 = 0x1D
    OTA_14 = 0x1E
    OTA_15 = 0x1F

    TEST = 0x20


class DataSubtype(IntEnum):
    """ESP-IDF data partition subtypes."""

    OTA = 0x00
    PHY = 0x01
    NVS = 0x02
    COREDUMP = 0x03
    NVS_KEYS = 0x04
    EFUSE = 0x05
    UNDEFINED = 0x06

    ESPHTTPD = 0x80
    FAT = 0x81
    SPIFFS = 0x82
    LITTLEFS = 0x83


@dataclass(frozen=True)
class Partition:
    """Single entry in an ESP-IDF binary partition table."""

    label: str
    type: int
    subtype: int
    offset: int
    size: int
    flags: int

    @property
    def end(self) -> int:
        return self.offset + self.size

    @property
    def is_ota_app(self) -> bool:
        return self.type == PartitionType.APP and AppSubtype.OTA_0 <= self.subtype <= AppSubtype.OTA_15

    @property
    def ota_index(self) -> int:
        if not self.is_ota_app:
            raise PartitionTableSpecError(f"partition '{self.label}' is not an OTA application slot")

        return self.subtype - AppSubtype.OTA_0

    def describe(self) -> dict[str, object]:
        return {
            "label": self.label,
            "type": self.type,
            "subtype": self.subtype,
            "offset": self.offset,
            "size": self.size,
            "flags": self.flags,
        }


@dataclass(frozen=True)
class PartitionTable:
    """Validated ESP-IDF partition table."""

    partitions: tuple[Partition, ...]
    md5_verified: bool = field(default=False, compare=False)

    def by_label(self, label: str) -> Partition:
        for part in self.partitions:
            if part.label == label:
                return part

        raise PartitionTableSpecError(f"partition table has no partition '{label}'")

    def find(self, ptype: int, subtype: int) -> Partition | None:
        for part in self.partitions:
            if part.type == ptype and part.subtype == subtype:
                return part

        return None

    @property
    def factory(self) -> Partition | None:
        return self.find(PartitionType.APP, AppSubtype.FACTORY)

    @property
    def ota_slots(self) -> tuple[Partition, ...]:
        return tuple(sorted((p for p in self.partitions if p.is_ota_app), key=lambda p: p.subtype))

    @property
    def otadata(self) -> Partition | None:
        return self.find(PartitionType.DATA, DataSubtype.OTA)

    @property
    def nvs(self) -> Partition | None:
        return self.find(PartitionType.DATA, DataSubtype.NVS)

    @property
    def filesystem(self) -> Partition | None:
        return self.find(PartitionType.DATA, DataSubtype.LITTLEFS) or self.find(PartitionType.DATA, DataSubtype.SPIFFS)

    @property
    def end(self) -> int:
        if not self.partitions:
            raise PartitionTableSpecError("partition table has no partitions")

        return max(p.end for p in self.partitions)

    def same_layout(self, other: PartitionTable) -> bool:
        return self.partitions == other.partitions


def parse_partition_table(data: Buffer) -> PartitionTable:
    """Parse and validate an ESP-IDF binary partition table blob."""
    mv = memoryview(data).cast("B")
    if len(mv) < ENTRY_SIZE:
        raise PartitionTableSpecError(f"partition table data too short: {len(mv)} bytes")

    partitions: list[Partition] = []
    md5_checked = False
    limit = min(len(mv), PARTITION_TABLE_SIZE) - ENTRY_SIZE + 1

    for pos in range(0, limit, ENTRY_SIZE):
        raw = bytes(mv[pos : pos + ENTRY_SIZE])
        if raw == b"\xff" * ENTRY_SIZE:
            break

        magic = raw[0] | (raw[1] << 8)
        if magic == MD5_MAGIC:
            if md5_checked:
                raise PartitionTableSpecError("partition table contains duplicate MD5 entry")
            expected = raw[16:32]
            if hashlib.md5(mv[:pos]).digest() != expected:
                raise PartitionTableSpecError("partition table MD5 does not match its entries")
            md5_checked = True
            continue

        if magic != ENTRY_MAGIC:
            raise PartitionTableSpecError(f"partition table entry {pos // ENTRY_SIZE} has unknown magic 0x{magic:04X}")
        if md5_checked:
            raise PartitionTableSpecError("partition table has an entry after its MD5 record")

        _, ptype, subtype, offset, size, label_raw, flags = _PART_ENTRY.unpack(raw)
        try:
            label = label_raw.split(b"\x00", 1)[0].decode("ascii")
        except UnicodeDecodeError as err:
            raise PartitionTableSpecError(f"partition table entry {pos // ENTRY_SIZE} has non-ASCII label") from err

        partitions.append(Partition(label=label, type=ptype, subtype=subtype, offset=offset, size=size, flags=flags))

    if not partitions:
        raise PartitionTableSpecError("partition table has no entries")

    _validate_partition_layout(partitions)
    return PartitionTable(tuple(partitions), md5_verified=md5_checked)


def _validate_partition_layout(partitions: list[Partition]) -> None:
    seen_labels: set[str] = set()
    min_offset = PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE

    for part in partitions:
        if part.label in seen_labels:
            raise PartitionTableSpecError(f"duplicate partition label '{part.label}'")
        seen_labels.add(part.label)

        if part.offset < min_offset or part.size == 0:
            raise PartitionTableSpecError(
                f"partition '{part.label}' has invalid range 0x{part.offset:X}+0x{part.size:X}"
            )

    ordered = sorted(partitions, key=lambda p: p.offset)
    for left, right in itertools.pairwise(ordered):
        if left.end > right.offset:
            raise PartitionTableSpecError(
                f"partitions '{left.label}' (ends 0x{left.end:X}) and "
                f"'{right.label}' (starts 0x{right.offset:X}) overlap"
            )


class OtaState(IntEnum):
    """ESP-IDF esp_ota_img_states_t values stored in otadata."""

    NEW = 0x0
    PENDING_VERIFY = 0x1
    VALID = 0x2
    INVALID = 0x3
    ABORTED = 0x4
    UNDEFINED = 0xFFFFFFFF


CONFIRMED_OTA_STATES: Final[frozenset[OtaState]] = frozenset({OtaState.VALID, OtaState.UNDEFINED})
UNCONFIRMED_OTA_STATES: Final[frozenset[OtaState]] = frozenset({OtaState.NEW, OtaState.PENDING_VERIFY})


@dataclass(frozen=True)
class OtaEntry:
    """Validated entry from one of the two 4 KB otadata sectors."""

    sector: int
    seq: int
    state: int


def otadata_crc(seq: int) -> int:
    """Compute ESP-IDF bootloader_common_ota_select_crc() for ota_seq."""
    if isinstance(seq, bool) or not 0 <= seq <= 0xFFFFFFFF:
        raise OtaDataSpecError(f"ota_seq must be uint32, got {seq!r}")

    return zlib.crc32(_U32_LE.pack(seq), 0xFFFFFFFF)


def _check_otadata_size(data: Buffer) -> memoryview:
    mv = memoryview(data).cast("B")
    if len(mv) < 2 * SECTOR_SIZE:
        raise OtaDataSpecError(f"otadata must contain at least 2 sectors ({2 * SECTOR_SIZE} bytes), got {len(mv)}")
    return mv


def _contiguous_ota_slots(table: PartitionTable) -> tuple[Partition, ...]:
    slots = table.ota_slots
    if not slots:
        raise OtaDataSpecError("partition table has no OTA application slots")

    actual = tuple(slot.ota_index for slot in slots)
    expected = tuple(range(len(slots)))
    if actual != expected:
        raise OtaDataSpecError(f"OTA application subtypes must be contiguous starting at ota_0 (got indices {actual})")

    return slots


def valid_ota_entries(data: Buffer, *, rollback_enabled: bool = False) -> list[OtaEntry]:
    """Return active, CRC-valid entries from the two otadata sectors."""
    mv = _check_otadata_size(data)

    ignored_states: set[int] = {OtaState.INVALID, OtaState.ABORTED}
    if rollback_enabled:
        ignored_states.add(OtaState.PENDING_VERIFY)

    entries: list[OtaEntry] = []
    for sector in (0, 1):
        seq, _, state, crc = _OTA_ENTRY.unpack_from(mv, sector * SECTOR_SIZE)
        if seq in (0, ERASED_SEQ) or crc != otadata_crc(seq):
            continue

        if state in ignored_states:
            continue

        entries.append(OtaEntry(sector=sector, seq=seq, state=state))

    return entries


def confirmed_ota_entries(data: Buffer, *, rollback_enabled: bool = False) -> list[OtaEntry]:
    """Return valid otadata entries whose state is confirmed (VALID or UNDEFINED)."""
    return [
        entry
        for entry in valid_ota_entries(data, rollback_enabled=rollback_enabled)
        if entry.state in CONFIRMED_OTA_STATES
    ]


def running_slot(table: PartitionTable, otadata: Buffer, *, rollback_enabled: bool = False) -> Partition:
    """Return the application slot selected by the ESP-IDF bootloader."""
    _check_otadata_size(otadata)

    slots = _contiguous_ota_slots(table)
    entries = valid_ota_entries(otadata, rollback_enabled=rollback_enabled)
    if not entries:
        return table.factory if table.factory is not None else slots[0]

    newest = max(entries, key=lambda e: e.seq)
    return slots[(newest.seq - 1) % len(slots)]


def target_slot(table: PartitionTable, otadata: Buffer, *, rollback_enabled: bool = False) -> Partition:
    """Choose the safe OTA write target slot while preserving rollback safety."""
    _check_otadata_size(otadata)
    slots = _contiguous_ota_slots(table)
    if len(slots) < 2:
        raise OtaDataSpecError(f"safe OTA target selection requires >= 2 OTA slots, got {len(slots)}")

    entries = valid_ota_entries(otadata, rollback_enabled=rollback_enabled)
    if not entries:
        return slots[0] if table.factory is not None else slots[1]

    confirmed = [e for e in entries if e.state in CONFIRMED_OTA_STATES]
    if confirmed:
        newest_confirmed = max(confirmed, key=lambda e: e.seq)
        confirmed_idx = (newest_confirmed.seq - 1) % len(slots)
        return slots[(confirmed_idx + 1) % len(slots)]

    unconfirmed = [e for e in entries if e.state in UNCONFIRMED_OTA_STATES]
    newest_unconfirmed = max(unconfirmed or entries, key=lambda e: e.seq)
    return slots[(newest_unconfirmed.seq - 1) % len(slots)]


def select_slot(
    table: PartitionTable,
    otadata: Buffer,
    target: Partition,
    state: OtaState,
    *,
    rollback_enabled: bool = False,
) -> tuple[int, bytes]:
    """Build the next 4 KB otadata sector update selecting target with rollback state.

    Never overwrites the only confirmed otadata sector.
    """
    _check_otadata_size(otadata)
    slots = _contiguous_ota_slots(table)
    if target not in slots:
        raise OtaDataSpecError(f"partition '{target.label}' is not an OTA slot of this table")
    if not 0 <= int(state) <= 0xFFFFFFFF:
        raise OtaDataSpecError(f"invalid OTA state {state!r}")

    count = len(slots)
    entries = valid_ota_entries(otadata, rollback_enabled=rollback_enabled)
    confirmed = [e for e in entries if e.state in CONFIRMED_OTA_STATES]

    if confirmed:
        newest_confirmed = max(confirmed, key=lambda e: e.seq)
        sector = (newest_confirmed.sector + 1) % 2
    elif entries:
        newest = max(entries, key=lambda e: e.seq)
        sector = newest.sector
    else:
        sector = 0

    target_idx = target.ota_index
    seq = max((e.seq for e in entries), default=0) + 1
    seq += (target_idx - ((seq - 1) % count)) % count
    if seq >= ERASED_SEQ:
        raise OtaDataSpecError("otadata sequence number overflow")

    entry = _OTA_ENTRY.pack(seq, b"\xff" * 20, int(state), otadata_crc(seq))

    return sector * SECTOR_SIZE, entry + b"\xff" * (SECTOR_SIZE - len(entry))


@dataclass(frozen=True)
class AppDescription:
    """Decoded ESP-IDF esp_app_desc_t header fields."""

    version: str
    project_name: str
    compile_time: str
    compile_date: str
    idf_version: str


def _cstr(raw: Buffer) -> str:
    return bytes(memoryview(raw).cast("B")).split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def parse_app_description(data: Buffer) -> AppDescription:
    """Parse esp_app_desc_t from the start of an ESP-IDF application image."""
    mv = memoryview(data).cast("B")
    min_len = APP_DESC_OFFSET + 144
    if len(mv) < min_len:
        raise AppDescSpecError(f"application image too short for esp_app_desc_t: {len(mv)} bytes (need >= {min_len})")

    if mv[0] != ESP_IMAGE_MAGIC:
        raise AppDescSpecError(f"not an ESP image: first byte 0x{mv[0]:02X}, expected 0x{ESP_IMAGE_MAGIC:02X}")

    (desc_magic,) = _U32_LE.unpack_from(mv, APP_DESC_OFFSET)
    if desc_magic != APP_DESC_MAGIC:
        if mv[APP_DESC_OFFSET] == BOOTLOADER_DESC_MAGIC:
            raise AppDescSpecError("image is an ESP bootloader, not an application")
        raise AppDescSpecError(
            f"missing esp_app_desc_t magic at 0x{APP_DESC_OFFSET:X}: "
            f"got 0x{desc_magic:08X}, expected 0x{APP_DESC_MAGIC:08X}"
        )

    d = APP_DESC_OFFSET
    return AppDescription(
        version=_cstr(mv[d + 16 : d + 48]),
        project_name=_cstr(mv[d + 48 : d + 80]),
        compile_time=_cstr(mv[d + 80 : d + 96]),
        compile_date=_cstr(mv[d + 96 : d + 112]),
        idf_version=_cstr(mv[d + 112 : d + 144]),
    )
