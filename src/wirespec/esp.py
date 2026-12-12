# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Espressif ESP-IDF binary layouts, metadata, SLIP framing, and ROM/stub bootloader codecs.

Derived from public ESP-IDF partition table, bootloader OTA selection,
esp_app_desc_t, and Espressif ROM Serial Protocol specifications.
"""

from __future__ import annotations

import hashlib
import itertools
import struct
import zlib
from collections.abc import Buffer, Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import Final

__all__ = [
    "APP_DESC_MAGIC",
    "APP_DESC_OFFSET",
    "BOOTLOADER_DESC_MAGIC",
    "CHIP_DETECT_MAGIC_REG_ADDR",
    "CONFIRMED_OTA_STATES",
    "DEFAULT_SLIP_MAX_FRAME_SIZE",
    "ENTRY_MAGIC",
    "ENTRY_SIZE",
    "ERASED_SEQ",
    "ESP32",
    "ESP32_C2",
    "ESP32_C3",
    "ESP32_C6",
    "ESP32_H2",
    "ESP32_P4",
    "ESP32_S2",
    "ESP32_S3",
    "ESP_CHIPS_BY_ID",
    "ESP_CHIPS_BY_NAME",
    "ESP_CHIP_BY_MAGIC",
    "ESP_IMAGE_CHECKSUM_SEED",
    "ESP_IMAGE_HEADER_SIZE",
    "ESP_IMAGE_MAGIC",
    "ESP_IMAGE_MAX_SEGMENTS",
    "ESP_IMAGE_SEGMENT_HEADER_SIZE",
    "ESP_IMAGE_SHA256_LEN",
    "MD5_MAGIC",
    "PARTITION_TABLE_OFFSET",
    "PARTITION_TABLE_SIZE",
    "SECTOR_SIZE",
    "SLIP_END",
    "SLIP_ESC",
    "SLIP_ESC_END",
    "SLIP_ESC_ESC",
    "UNCONFIRMED_OTA_STATES",
    "AppDescSpecError",
    "AppDescription",
    "AppSubtype",
    "DataSubtype",
    "EspBootloaderError",
    "EspChipSpec",
    "EspCommand",
    "EspFullImageApp",
    "EspFullImageReport",
    "EspImageInfo",
    "EspImageSpecError",
    "EspResponse",
    "EspSecurityInfo",
    "EspSpecError",
    "OtaDataSpecError",
    "OtaEntry",
    "OtaState",
    "Partition",
    "PartitionTable",
    "PartitionTableSpecError",
    "PartitionType",
    "SlipDeframer",
    "SlipFrameError",
    "confirmed_ota_entries",
    "decode_esp_response",
    "decode_security_info",
    "decode_spi_flash_md5",
    "encode_change_baudrate_payload",
    "encode_erase_region_payload",
    "encode_esp_command",
    "encode_flash_begin_payload",
    "encode_flash_data_payload",
    "encode_flash_defl_begin_payload",
    "encode_flash_defl_data_payload",
    "encode_flash_defl_end_payload",
    "encode_flash_end_payload",
    "encode_mem_begin_payload",
    "encode_mem_data_payload",
    "encode_mem_end_payload",
    "encode_read_flash_payload",
    "encode_read_reg_payload",
    "encode_spi_attach_payload",
    "encode_spi_flash_md5_payload",
    "encode_spi_set_params_payload",
    "encode_sync_payload",
    "encode_write_reg_payload",
    "esp_checksum",
    "esp_chip_by_id",
    "esp_chip_by_name",
    "esp_image_length",
    "inspect_esp_full_image",
    "otadata_crc",
    "parse_app_description",
    "parse_partition_table",
    "running_slot",
    "select_slot",
    "slip_encode",
    "target_slot",
    "valid_ota_entries",
    "verify_esp_image",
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
ESP_IMAGE_HEADER_SIZE: Final = 24
ESP_IMAGE_SEGMENT_HEADER_SIZE: Final = 8
ESP_IMAGE_CHECKSUM_SEED: Final = 0xEF
ESP_IMAGE_SHA256_LEN: Final = 32
ESP_IMAGE_MAX_SEGMENTS: Final = 16
APP_DESC_OFFSET: Final = 0x20
APP_DESC_MAGIC: Final = 0xABCD5432
BOOTLOADER_DESC_MAGIC: Final = 0x50

_IMAGE_HEADER: Final = struct.Struct("<BBBBIB3sHBHH4sB")
_SEGMENT_HEADER: Final = struct.Struct("<II")


class EspSpecError(ValueError):
    """Base error for ESP-IDF binary layout and metadata specifications."""


class EspImageSpecError(EspSpecError):
    """Invalid, truncated, or corrupt ESP-IDF binary image."""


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


@dataclass(frozen=True)
class EspChipSpec:
    """Public ESP-IDF image chip ID and default flash layout offsets."""

    name: str
    image_chip_id: int
    bootloader_offset: int
    partition_table_offset: int = PARTITION_TABLE_OFFSET


ESP32: Final = EspChipSpec(name="ESP32", image_chip_id=0x0000, bootloader_offset=0x1000)
ESP32_S2: Final = EspChipSpec(name="ESP32-S2", image_chip_id=0x0002, bootloader_offset=0x1000)
ESP32_C3: Final = EspChipSpec(name="ESP32-C3", image_chip_id=0x0005, bootloader_offset=0x0000)
ESP32_S3: Final = EspChipSpec(name="ESP32-S3", image_chip_id=0x0009, bootloader_offset=0x0000)
ESP32_C2: Final = EspChipSpec(name="ESP32-C2", image_chip_id=0x000C, bootloader_offset=0x0000)
ESP32_C6: Final = EspChipSpec(name="ESP32-C6", image_chip_id=0x000D, bootloader_offset=0x0000)
ESP32_H2: Final = EspChipSpec(name="ESP32-H2", image_chip_id=0x0010, bootloader_offset=0x0000)
ESP32_P4: Final = EspChipSpec(name="ESP32-P4", image_chip_id=0x0012, bootloader_offset=0x2000)

_ALL_ESP_CHIPS: Final[tuple[EspChipSpec, ...]] = (
    ESP32,
    ESP32_S2,
    ESP32_C3,
    ESP32_S3,
    ESP32_C2,
    ESP32_C6,
    ESP32_H2,
    ESP32_P4,
)

ESP_CHIPS_BY_NAME: Final[dict[str, EspChipSpec]] = {chip.name: chip for chip in _ALL_ESP_CHIPS}
ESP_CHIPS_BY_ID: Final[dict[int, EspChipSpec]] = {chip.image_chip_id: chip for chip in _ALL_ESP_CHIPS}


def esp_chip_by_name(name: str) -> EspChipSpec:
    """Look up an ESP chip specification by canonical name (e.g. ``'ESP32-S3'``)."""
    chip = ESP_CHIPS_BY_NAME.get(name)
    if chip is None:
        known = ", ".join(ESP_CHIPS_BY_NAME)
        raise EspSpecError(f"unknown ESP chip {name!r} (expected one of: {known})")
    return chip


def esp_chip_by_id(chip_id: int) -> EspChipSpec:
    """Look up an ESP chip specification by ESP-IDF image header ``chip_id``."""
    if isinstance(chip_id, bool):
        raise EspSpecError("chip_id must be an integer, got bool")
    chip = ESP_CHIPS_BY_ID.get(chip_id)
    if chip is None:
        raise EspSpecError(f"unknown ESP image chip_id 0x{chip_id:04X}")
    return chip


@dataclass(frozen=True)
class EspImageInfo:
    """Verified ESP-IDF binary image header and integrity summary."""

    chip_id: int
    chip: EspChipSpec | None
    segment_count: int
    entry_addr: int
    hash_appended: bool
    image_length: int
    checksum: int
    sha256: bytes | None


def _parse_esp_image(mv: memoryview, *, verify: bool) -> EspImageInfo:
    total = len(mv)
    if total < ESP_IMAGE_HEADER_SIZE:
        raise EspImageSpecError(f"ESP image too short for 24-byte header: {total} bytes")

    (
        magic,
        segment_count,
        _spi_mode,
        _spi_speed_size,
        entry_addr,
        _wp_pin,
        _spi_pin_drv,
        chip_id,
        _min_rev,
        _min_rev_full,
        _max_rev_full,
        _reserved,
        hash_appended_raw,
    ) = _IMAGE_HEADER.unpack_from(mv, 0)

    if magic != ESP_IMAGE_MAGIC:
        raise EspImageSpecError(f"invalid ESP image magic 0x{magic:02X} (expected 0x{ESP_IMAGE_MAGIC:02X})")
    if not 1 <= segment_count <= ESP_IMAGE_MAX_SEGMENTS:
        raise EspImageSpecError(
            f"invalid ESP image segment_count {segment_count} (expected 1..={ESP_IMAGE_MAX_SEGMENTS})"
        )
    if hash_appended_raw not in (0, 1):
        raise EspImageSpecError(f"invalid ESP image hash_appended flag {hash_appended_raw} (expected 0 or 1)")

    hash_appended = hash_appended_raw == 1
    pos = ESP_IMAGE_HEADER_SIZE
    checksum = ESP_IMAGE_CHECKSUM_SEED

    for idx in range(segment_count):
        if pos + ESP_IMAGE_SEGMENT_HEADER_SIZE > total:
            raise EspImageSpecError(f"truncated ESP image segment {idx} header at offset 0x{pos:X}")
        _load_addr, seg_len = _SEGMENT_HEADER.unpack_from(mv, pos)
        pos += ESP_IMAGE_SEGMENT_HEADER_SIZE
        if pos + seg_len > total:
            raise EspImageSpecError(
                f"truncated ESP image segment {idx} data at offset 0x{pos:X}: "
                f"needs {seg_len} bytes, only {total - pos} available"
            )
        if verify:
            for byte in mv[pos : pos + seg_len]:
                checksum ^= byte
        pos += seg_len

    end_after_checksum = ((pos // 16) + 1) * 16
    image_length = end_after_checksum + (ESP_IMAGE_SHA256_LEN if hash_appended else 0)
    if image_length > total:
        raise EspImageSpecError(f"truncated ESP image footer: needs {image_length} bytes, only {total} available")

    stored_checksum = mv[end_after_checksum - 1]
    sha256_bytes: bytes | None = None

    if verify:
        if stored_checksum != checksum:
            raise EspImageSpecError(
                f"ESP image XOR checksum mismatch at 0x{end_after_checksum - 1:X}: "
                f"expected 0x{checksum:02X}, got 0x{stored_checksum:02X}"
            )
        if hash_appended:
            expected_sha = hashlib.sha256(mv[:end_after_checksum]).digest()
            actual_sha = bytes(mv[end_after_checksum:image_length])
            if actual_sha != expected_sha:
                raise EspImageSpecError("ESP image SHA-256 trailer mismatch")
            sha256_bytes = actual_sha
    elif hash_appended:
        sha256_bytes = bytes(mv[end_after_checksum:image_length])

    return EspImageInfo(
        chip_id=chip_id,
        chip=ESP_CHIPS_BY_ID.get(chip_id),
        segment_count=segment_count,
        entry_addr=entry_addr,
        hash_appended=hash_appended,
        image_length=image_length,
        checksum=stored_checksum,
        sha256=sha256_bytes,
    )


def esp_image_length(data: Buffer) -> int:
    """Return the exact byte length of an ESP-IDF binary image (including checksum and optional SHA-256)."""
    mv = memoryview(data).cast("B")
    return _parse_esp_image(mv, verify=False).image_length


def verify_esp_image(data: Buffer) -> EspImageInfo:
    """Parse and verify an ESP-IDF image's 24-byte header, segments, XOR checksum, and optional SHA-256."""
    mv = memoryview(data).cast("B")
    return _parse_esp_image(mv, verify=True)


@dataclass(frozen=True)
class EspFullImageApp:
    """Verified application partition entry inside a merged full-flash ESP-IDF image."""

    partition: Partition
    image: EspImageInfo
    app_description: AppDescription | None


@dataclass(frozen=True)
class EspFullImageReport:
    """Inspection summary of a merged full-flash ESP-IDF binary image."""

    chip: EspChipSpec | None
    bootloader_offset: int
    bootloader: EspImageInfo
    partition_table: PartitionTable
    apps: tuple[EspFullImageApp, ...]


def inspect_esp_full_image(data: Buffer, *, chip: EspChipSpec | None = None) -> EspFullImageReport:
    """Inspect a merged full-flash ESP-IDF binary starting at flash offset 0x0."""
    mv = memoryview(data).cast("B")

    bootloader_offset: int
    bootloader: EspImageInfo
    resolved_chip: EspChipSpec | None

    if chip is not None:
        bootloader_offset = chip.bootloader_offset
        if bootloader_offset >= len(mv):
            raise EspImageSpecError(
                f"{chip.name}: full image too short ({len(mv)} bytes) for bootloader at 0x{bootloader_offset:X}"
            )
        bootloader = verify_esp_image(mv[bootloader_offset:])
        if bootloader.chip_id != chip.image_chip_id:
            raise EspImageSpecError(
                f"{chip.name}: bootloader chip_id 0x{bootloader.chip_id:04X} "
                f"does not match expected 0x{chip.image_chip_id:04X}"
            )
        resolved_chip = chip
    else:
        found: tuple[int, EspImageInfo, EspChipSpec | None] | None = None
        for offset in (0x0000, 0x1000, 0x2000):
            if offset >= len(mv) or mv[offset] != ESP_IMAGE_MAGIC:
                continue
            try:
                candidate = verify_esp_image(mv[offset:])
            except EspImageSpecError:
                continue
            detected = ESP_CHIPS_BY_ID.get(candidate.chip_id)
            if detected is not None and detected.bootloader_offset != offset:
                continue
            found = (offset, candidate, detected)
            break
        if found is None:
            raise EspImageSpecError("no valid ESP-IDF bootloader found at 0x0000, 0x1000, or 0x2000")
        bootloader_offset, bootloader, resolved_chip = found

    pt_offset = resolved_chip.partition_table_offset if resolved_chip is not None else PARTITION_TABLE_OFFSET
    if pt_offset + ENTRY_SIZE > len(mv):
        raise EspImageSpecError(f"full image too short ({len(mv)} bytes) for partition table at 0x{pt_offset:X}")
    table = parse_partition_table(mv[pt_offset : pt_offset + PARTITION_TABLE_SIZE])

    apps: list[EspFullImageApp] = []
    for part in table.partitions:
        if part.type != PartitionType.APP or part.offset >= len(mv):
            continue
        if mv[part.offset] != ESP_IMAGE_MAGIC:
            continue
        slot_mv = mv[part.offset : min(len(mv), part.end)]
        app_info = verify_esp_image(slot_mv)
        if resolved_chip is not None and app_info.chip_id != resolved_chip.image_chip_id:
            raise EspImageSpecError(
                f"{resolved_chip.name}: app partition '{part.label}' chip_id 0x{app_info.chip_id:04X} "
                f"does not match expected 0x{resolved_chip.image_chip_id:04X}"
            )
        app_desc: AppDescription | None = None
        if app_info.image_length >= APP_DESC_OFFSET + 144:
            app_desc = parse_app_description(slot_mv)
        apps.append(EspFullImageApp(partition=part, image=app_info, app_description=app_desc))

    return EspFullImageReport(
        chip=resolved_chip,
        bootloader_offset=bootloader_offset,
        bootloader=bootloader,
        partition_table=table,
        apps=tuple(apps),
    )


# ---------------------------------------------------------------------------
# Pure SLIP framing (RFC 1055)
# ---------------------------------------------------------------------------

SLIP_END: Final = 0xC0
SLIP_ESC: Final = 0xDB
SLIP_ESC_END: Final = 0xDC
SLIP_ESC_ESC: Final = 0xDD
DEFAULT_SLIP_MAX_FRAME_SIZE: Final = 65536


class SlipFrameError(EspSpecError):
    """Malformed or oversized SLIP frame."""


def slip_encode(payload: Buffer) -> bytes:
    """Wrap *payload* in SLIP framing delimiters with RFC 1055 byte escaping."""
    raw = bytes(memoryview(payload).cast("B"))
    escaped = raw.replace(b"\xdb", b"\xdb\xdd").replace(b"\xc0", b"\xdb\xdc")
    return b"\xc0" + escaped + b"\xc0"


class SlipDeframer:
    """Stateful byte-stream SLIP deframer."""

    def __init__(self, max_frame_size: int = DEFAULT_SLIP_MAX_FRAME_SIZE) -> None:
        if isinstance(max_frame_size, bool) or max_frame_size <= 0:
            raise SlipFrameError(f"max_frame_size must be a positive integer, got {max_frame_size!r}")
        self._max_frame_size = max_frame_size
        self._buf = bytearray()
        self._escaped = False

    def reset(self) -> None:
        """Clear partial frame buffer and escape state."""
        self._buf.clear()
        self._escaped = False

    def feed(self, data: Buffer) -> list[bytes]:
        """Ingest raw stream bytes and return any complete unframed SLIP payloads."""
        frames: list[bytes] = []
        mv = memoryview(data).cast("B")
        max_size = self._max_frame_size
        buf = self._buf
        escaped = self._escaped

        for byte in mv:
            if escaped:
                escaped = False
                if byte == SLIP_ESC_END:
                    decoded = SLIP_END
                elif byte == SLIP_ESC_ESC:
                    decoded = SLIP_ESC
                else:
                    self.reset()
                    raise SlipFrameError(f"invalid SLIP escape byte 0x{byte:02X} after 0xDB")
                if len(buf) >= max_size:
                    self.reset()
                    raise SlipFrameError(f"SLIP frame exceeds max_frame_size ({max_size} bytes)")
                buf.append(decoded)
            elif byte == SLIP_END:
                if buf:
                    frames.append(bytes(buf))
                    buf.clear()
            elif byte == SLIP_ESC:
                escaped = True
            else:
                if len(buf) >= max_size:
                    self.reset()
                    raise SlipFrameError(f"SLIP frame exceeds max_frame_size ({max_size} bytes)")
                buf.append(byte)

        self._escaped = escaped
        return frames


# ---------------------------------------------------------------------------
# ESP ROM & stub bootloader serial protocol
# ---------------------------------------------------------------------------

_ESP_DIR_REQUEST: Final = 0x00
_ESP_DIR_RESPONSE: Final = 0x01
_ESP_PACKET_HEADER: Final = struct.Struct("<BBHI")
_ESP_U32_PAIR: Final = struct.Struct("<II")
_ESP_U32_QUAD: Final = struct.Struct("<IIII")
_ESP_U32_HEX: Final = struct.Struct("<IIIIII")
_ESP_DATA_HEADER_SIZE: Final = 16
_ESP_SYNC_PAYLOAD: Final = b"\x07\x07\x12\x20" + b"\x55" * 32

CHIP_DETECT_MAGIC_REG_ADDR: Final = 0x40001000

ESP_CHIP_BY_MAGIC: Final[Mapping[int, EspChipSpec]] = MappingProxyType(
    {
        0x00F01D83: ESP32,
        0x000007C6: ESP32_S2,
        0x00000009: ESP32_S3,
        0x6921506F: ESP32_C3,
        0x1B31506F: ESP32_C3,
        0x6F51306F: ESP32_C2,
        0x2CE0806F: ESP32_C6,
        0xD7B73E80: ESP32_H2,
    }
)


class EspBootloaderError(EspSpecError):
    """Malformed ESP ROM/stub bootloader command or response packet."""


class EspCommand(IntEnum):
    """Espressif ROM and stub serial bootloader command opcodes."""

    FLASH_BEGIN = 0x02
    FLASH_DATA = 0x03
    FLASH_END = 0x04
    MEM_BEGIN = 0x05
    MEM_END = 0x06
    MEM_DATA = 0x07
    SYNC = 0x08
    WRITE_REG = 0x09
    READ_REG = 0x0A
    SPI_SET_PARAMS = 0x0B
    SPI_ATTACH = 0x0D
    CHANGE_BAUDRATE = 0x0F
    FLASH_DEFL_BEGIN = 0x10
    FLASH_DEFL_DATA = 0x11
    FLASH_DEFL_END = 0x12
    SPI_FLASH_MD5 = 0x13
    GET_SECURITY_INFO = 0x14

    # Stub-extended commands
    ERASE_FLASH = 0xD0
    ERASE_REGION = 0xD1
    READ_FLASH = 0xD2
    RUN_USER_CODE = 0xD3


@dataclass(frozen=True, slots=True)
class EspResponse:
    """Decoded ESP ROM/stub bootloader response packet."""

    cmd: int
    size: int
    value: int
    data: bytes
    status: int
    error: int


def _check_u8(name: str, value: int) -> int:
    if isinstance(value, bool) or not 0 <= value <= 0xFF:
        raise EspBootloaderError(f"{name} must be uint8 (0..0xFF), got {value!r}")
    return int(value)


def _check_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
        raise EspBootloaderError(f"{name} must be uint32 (0..0xFFFFFFFF), got {value!r}")
    return int(value)


def _check_bool(name: str, value: bool) -> bool:
    if not isinstance(value, bool):
        raise EspBootloaderError(f"{name} must be a bool, got {value!r}")
    return value


def esp_checksum(data: Buffer) -> int:
    """Compute the 0xEF-seeded XOR checksum over *data* (uint8)."""
    checksum = ESP_IMAGE_CHECKSUM_SEED
    for byte in memoryview(data).cast("B"):
        checksum ^= byte
    return checksum


def encode_esp_command(cmd: EspCommand | int, data: Buffer = b"", checksum: int = 0) -> bytes:
    """Encode an ESP ROM/stub bootloader command packet and wrap it in SLIP framing."""
    opcode = _check_u8("cmd", cmd)
    csum = _check_u32("checksum", checksum)
    raw = bytes(memoryview(data).cast("B"))
    if len(raw) > 0xFFFF:
        raise EspBootloaderError(f"ESP command payload exceeds uint16 length limit: {len(raw)} bytes")
    packet = _ESP_PACKET_HEADER.pack(_ESP_DIR_REQUEST, opcode, len(raw), csum) + raw
    return slip_encode(packet)


def decode_esp_response(frame: Buffer, *, stub: bool = False) -> EspResponse:
    """Decode an unframed SLIP payload into an :class:`EspResponse`."""
    _check_bool("stub", stub)
    mv = memoryview(frame).cast("B")
    if len(mv) < _ESP_PACKET_HEADER.size:
        raise EspBootloaderError(f"ESP response too short: {len(mv)} bytes (need >= {_ESP_PACKET_HEADER.size})")

    direction, cmd, size, value = _ESP_PACKET_HEADER.unpack_from(mv, 0)
    if direction != _ESP_DIR_RESPONSE:
        raise EspBootloaderError(
            f"invalid ESP response direction 0x{direction:02X} (expected 0x{_ESP_DIR_RESPONSE:02X})"
        )

    body = bytes(mv[_ESP_PACKET_HEADER.size :])
    if len(body) != size:
        raise EspBootloaderError(f"ESP response body length mismatch: header declares {size}, got {len(body)}")

    status_len = 2 if stub else 4
    if size < status_len:
        raise EspBootloaderError(f"ESP response body too short for {status_len}-byte status trailer: {size} bytes")

    status = body[-status_len]
    error = body[-status_len + 1]
    data = body[:-status_len]
    return EspResponse(cmd=cmd, size=size, value=value, data=data, status=status, error=error)


def encode_sync_payload() -> bytes:
    """Build the 36-byte payload for ``EspCommand.SYNC``."""
    return _ESP_SYNC_PAYLOAD


def encode_read_reg_payload(addr: int) -> bytes:
    """Build the 4-byte payload for ``EspCommand.READ_REG``."""
    return _U32_LE.pack(_check_u32("addr", addr))


def encode_write_reg_payload(
    addr: int,
    value: int,
    mask: int = 0xFFFFFFFF,
    delay_us: int = 0,
) -> bytes:
    """Build the 16-byte payload for ``EspCommand.WRITE_REG``."""
    return _ESP_U32_QUAD.pack(
        _check_u32("addr", addr),
        _check_u32("value", value),
        _check_u32("mask", mask),
        _check_u32("delay_us", delay_us),
    )


def encode_change_baudrate_payload(new_baud: int, old_baud: int = 0) -> bytes:
    """Build the 8-byte payload for ``EspCommand.CHANGE_BAUDRATE``."""
    return _ESP_U32_PAIR.pack(_check_u32("new_baud", new_baud), _check_u32("old_baud", old_baud))


def encode_spi_attach_payload(hspi_arg: int = 0, *, stub: bool = False) -> bytes:
    """Build the 4-byte (stub) or 8-byte (ROM) payload for ``EspCommand.SPI_ATTACH``."""
    _check_bool("stub", stub)
    arg = _check_u32("hspi_arg", hspi_arg)
    if stub:
        return _U32_LE.pack(arg)
    return _ESP_U32_PAIR.pack(arg, 0)


def encode_spi_set_params_payload(
    flash_id: int,
    total_size: int,
    block_size: int,
    sector_size: int,
    page_size: int,
    status_mask: int,
) -> bytes:
    """Build the 24-byte payload for ``EspCommand.SPI_SET_PARAMS``."""
    return _ESP_U32_HEX.pack(
        _check_u32("flash_id", flash_id),
        _check_u32("total_size", total_size),
        _check_u32("block_size", block_size),
        _check_u32("sector_size", sector_size),
        _check_u32("page_size", page_size),
        _check_u32("status_mask", status_mask),
    )


def encode_flash_begin_payload(size: int, num_blocks: int, block_size: int, offset: int) -> bytes:
    """Build the 16-byte payload for ``EspCommand.FLASH_BEGIN``."""
    return _ESP_U32_QUAD.pack(
        _check_u32("size", size),
        _check_u32("num_blocks", num_blocks),
        _check_u32("block_size", block_size),
        _check_u32("offset", offset),
    )


def _encode_data_block_payload(block: Buffer, seq: int) -> tuple[bytes, int]:
    seq_u32 = _check_u32("seq", seq)
    raw = bytes(memoryview(block).cast("B"))
    if len(raw) > 0xFFFF - _ESP_DATA_HEADER_SIZE:
        raise EspBootloaderError(
            f"data block exceeds ESP packet limit ({0xFFFF - _ESP_DATA_HEADER_SIZE} bytes): {len(raw)} bytes"
        )
    payload = _ESP_U32_QUAD.pack(len(raw), seq_u32, 0, 0) + raw
    return payload, esp_checksum(raw)


def encode_flash_data_payload(block: Buffer, seq: int) -> tuple[bytes, int]:
    """Build ``(payload, checksum)`` for ``EspCommand.FLASH_DATA``."""
    return _encode_data_block_payload(block, seq)


def encode_flash_end_payload(reboot: bool) -> bytes:
    """Build the 4-byte payload for ``EspCommand.FLASH_END`` (0 = reboot, 1 = stay in loader)."""
    return _U32_LE.pack(0 if _check_bool("reboot", reboot) else 1)


def encode_flash_defl_begin_payload(
    uncompressed_size: int,
    num_blocks: int,
    block_size: int,
    offset: int,
) -> bytes:
    """Build the 16-byte payload for ``EspCommand.FLASH_DEFL_BEGIN``."""
    return _ESP_U32_QUAD.pack(
        _check_u32("uncompressed_size", uncompressed_size),
        _check_u32("num_blocks", num_blocks),
        _check_u32("block_size", block_size),
        _check_u32("offset", offset),
    )


def encode_flash_defl_data_payload(block: Buffer, seq: int) -> tuple[bytes, int]:
    """Build ``(payload, checksum)`` for ``EspCommand.FLASH_DEFL_DATA``."""
    return _encode_data_block_payload(block, seq)


def encode_flash_defl_end_payload(reboot: bool) -> bytes:
    """Build the 4-byte payload for ``EspCommand.FLASH_DEFL_END`` (0 = reboot, 1 = stay in loader)."""
    return _U32_LE.pack(0 if _check_bool("reboot", reboot) else 1)


def encode_mem_begin_payload(size: int, num_blocks: int, block_size: int, offset: int) -> bytes:
    """Build the 16-byte payload for ``EspCommand.MEM_BEGIN``."""
    return _ESP_U32_QUAD.pack(
        _check_u32("size", size),
        _check_u32("num_blocks", num_blocks),
        _check_u32("block_size", block_size),
        _check_u32("offset", offset),
    )


def encode_mem_data_payload(block: Buffer, seq: int) -> tuple[bytes, int]:
    """Build ``(payload, checksum)`` for ``EspCommand.MEM_DATA``."""
    return _encode_data_block_payload(block, seq)


def encode_mem_end_payload(no_entry: bool, entry_addr: int) -> bytes:
    """Build the 8-byte payload for ``EspCommand.MEM_END``."""
    flag = 1 if _check_bool("no_entry", no_entry) else 0
    return _ESP_U32_PAIR.pack(flag, _check_u32("entry_addr", entry_addr))


def encode_spi_flash_md5_payload(offset: int, size: int) -> bytes:
    """Build the 16-byte payload for ``EspCommand.SPI_FLASH_MD5``."""
    return _ESP_U32_QUAD.pack(_check_u32("offset", offset), _check_u32("size", size), 0, 0)


def decode_spi_flash_md5(resp: EspResponse) -> bytes:
    """Extract the 16-byte raw MD5 digest from an ``EspCommand.SPI_FLASH_MD5`` response."""
    if resp.cmd != EspCommand.SPI_FLASH_MD5:
        raise EspBootloaderError(
            f"expected SPI_FLASH_MD5 response (0x{EspCommand.SPI_FLASH_MD5:02X}), got 0x{resp.cmd:02X}"
        )
    if resp.status != 0:
        raise EspBootloaderError(f"SPI_FLASH_MD5 failed with status=0x{resp.status:02X}, error=0x{resp.error:02X}")

    if len(resp.data) == 16:
        return resp.data
    if len(resp.data) == 32:
        try:
            digest = bytes.fromhex(resp.data.decode("ascii"))
        except (UnicodeDecodeError, ValueError) as err:
            raise EspBootloaderError("SPI_FLASH_MD5 32-byte ROM digest is not valid ASCII hex") from err
        if len(digest) != 16:
            raise EspBootloaderError("SPI_FLASH_MD5 32-byte ROM digest contains invalid whitespace")
        return digest

    raise EspBootloaderError(
        f"SPI_FLASH_MD5 digest must be 16 raw bytes (stub) or 32 ASCII hex bytes (ROM), got {len(resp.data)}"
    )


def encode_erase_region_payload(offset: int, size: int) -> bytes:
    """Build the 8-byte payload for stub ``EspCommand.ERASE_REGION``."""
    return _ESP_U32_PAIR.pack(_check_u32("offset", offset), _check_u32("size", size))


def encode_read_flash_payload(offset: int, size: int, block_size: int, max_in_flight: int) -> bytes:
    """Build the 16-byte payload for stub ``EspCommand.READ_FLASH``."""
    return _ESP_U32_QUAD.pack(
        _check_u32("offset", offset),
        _check_u32("size", size),
        _check_u32("block_size", block_size),
        _check_u32("max_in_flight", max_in_flight),
    )


_ESP_SEC_BASE = struct.Struct("<IB7B")
_ESP_U32_SINGLE = struct.Struct("<I")


@dataclass(frozen=True, slots=True)
class EspSecurityInfo:
    """Decoded payload of ``EspCommand.GET_SECURITY_INFO`` (``0x14``)."""

    flags: int
    flash_crypt_cnt: int
    key_purposes: tuple[int, ...]
    chip_id: int | None = None
    eco_version: int | None = None


def decode_security_info(resp: EspResponse) -> EspSecurityInfo:
    """Decode an ``EspCommand.GET_SECURITY_INFO`` (``0x14``) ROM response.

    Format (Espressif ROM bootloader protocol):
    - Bytes 0..3:   ``flags`` (uint32 LE)
    - Byte  4:      ``flash_crypt_cnt`` (uint8)
    - Bytes 5..11:  ``key_purposes[7]`` (7 x uint8)
    - Bytes 12..15: ``chip_id`` (uint32 LE, omitted on ESP32-S2 12-byte replies)
    - Bytes 16..19: ``eco_version`` (uint32 LE, present on 20-byte replies)
    """
    if resp.cmd != EspCommand.GET_SECURITY_INFO:
        raise EspBootloaderError(
            f"expected GET_SECURITY_INFO response (0x{EspCommand.GET_SECURITY_INFO:02X}), got 0x{resp.cmd:02X}"
        )
    if resp.status != 0:
        raise EspBootloaderError(f"GET_SECURITY_INFO failed with status=0x{resp.status:02X}, error=0x{resp.error:02X}")
    if len(resp.data) < _ESP_SEC_BASE.size:
        raise EspBootloaderError(
            f"GET_SECURITY_INFO payload too short: expected >= {_ESP_SEC_BASE.size} bytes, got {len(resp.data)}"
        )
    unpacked = _ESP_SEC_BASE.unpack_from(resp.data, 0)
    flags = unpacked[0]
    flash_crypt_cnt = unpacked[1]
    key_purposes = tuple(int(v) for v in unpacked[2:9])
    chip_id = _ESP_U32_SINGLE.unpack_from(resp.data, 12)[0] if len(resp.data) >= 16 else None
    eco_version = _ESP_U32_SINGLE.unpack_from(resp.data, 16)[0] if len(resp.data) >= 20 else None
    return EspSecurityInfo(
        flags=flags,
        flash_crypt_cnt=flash_crypt_cnt,
        key_purposes=key_purposes,
        chip_id=chip_id,
        eco_version=eco_version,
    )
