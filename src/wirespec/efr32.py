# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Silicon Labs Series 2 (EFR32xG21/xG24/xG26) flash maps and GBLv3 validators.

References: Silicon Labs EFR32xG21-RM, EFR32xG24-RM, EFR32xG26-RM, and UG489
(Gecko Bootloader User's Guide).
"""

from __future__ import annotations

import json
import struct
import zlib
from collections.abc import Buffer, Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType
from typing import Final, Protocol

from .sbl import MemoryRegion

__all__ = [
    "EFR32MG21",
    "EFR32MG21_768K",
    "EFR32MG21_1024K",
    "EFR32MG24",
    "EFR32MG24_1024K",
    "EFR32MG24_1536K",
    "EFR32MG26",
    "EFR32MG26_3200K",
    "EFR32_CHIPS",
    "FORBIDDEN_APP_TAG_IDS",
    "MAX_GBL3_TAGS",
    "NABUCASA_FW_TYPE_ALIASES",
    "Efr32ChipSpec",
    "Efr32SpecError",
    "Gbl3Tag",
    "Gbl3TagId",
    "Gbl3ValidationReport",
    "GblTagProtocol",
    "GblValidationError",
    "NabuCasaGblMetadata",
    "efr32_chip_by_name",
    "extract_gbl3_metadata",
    "inspect_gbl3_for_chip",
    "normalize_nabucasa_fw_type",
    "parse_gbl3_tags",
    "parse_nabucasa_gbl_metadata",
    "validate_gbl3_for_chip",
]

_TAG_HEADER: Final = struct.Struct("<II")
_U32_LE: Final = struct.Struct("<I")

MAX_GBL3_TAGS: Final = 4096


class Efr32SpecError(ValueError):
    """Base error for Silicon Labs EFR32 memory map and GBL specifications."""


class GblValidationError(Efr32SpecError):
    """Malformed GBLv3 image or image incompatible with the target chip."""


@dataclass(frozen=True)
class Efr32ChipSpec:
    """Public flash and bootloader memory map for an EFR32 Series 2 SoC."""

    name: str
    family: str
    flash_base: int
    flash_size: int
    page_size: int
    bootloader_size: int
    userdata_base: int = 0x0FE00000
    devinfo_base: int = 0x0FE08000

    @property
    def flash_end(self) -> int:
        return self.flash_base + self.flash_size

    @property
    def app_start(self) -> int:
        return self.flash_base + self.bootloader_size

    @property
    def app_end(self) -> int:
        return self.flash_end

    @property
    def regions(self) -> tuple[MemoryRegion, ...]:
        return (MemoryRegion("flash", self.flash_base, self.flash_size),)


EFR32MG21_768K: Final = Efr32ChipSpec(
    name="EFR32MG21_768K",
    family="EFR32MG21",
    flash_base=0x00000000,
    flash_size=768 * 1024,
    page_size=8192,
    bootloader_size=16 * 1024,
)

EFR32MG21_1024K: Final = Efr32ChipSpec(
    name="EFR32MG21_1024K",
    family="EFR32MG21",
    flash_base=0x00000000,
    flash_size=1024 * 1024,
    page_size=8192,
    bootloader_size=16 * 1024,
)

EFR32MG24_1024K: Final = Efr32ChipSpec(
    name="EFR32MG24_1024K",
    family="EFR32MG24",
    flash_base=0x08000000,
    flash_size=1024 * 1024,
    page_size=8192,
    bootloader_size=24 * 1024,
)

EFR32MG24_1536K: Final = Efr32ChipSpec(
    name="EFR32MG24_1536K",
    family="EFR32MG24",
    flash_base=0x08000000,
    flash_size=1536 * 1024,
    page_size=8192,
    bootloader_size=24 * 1024,
)

EFR32MG26_3200K: Final = Efr32ChipSpec(
    name="EFR32MG26_3200K",
    family="EFR32MG26",
    flash_base=0x08000000,
    flash_size=3200 * 1024,
    page_size=8192,
    bootloader_size=24 * 1024,
)

EFR32MG21: Final = EFR32MG21_768K
EFR32MG24: Final = EFR32MG24_1024K
EFR32MG26: Final = EFR32MG26_3200K

EFR32_CHIPS: Final[dict[str, Efr32ChipSpec]] = {
    "EFR32MG21": EFR32MG21,
    "EFR32MG21_768K": EFR32MG21_768K,
    "EFR32MG21_1024K": EFR32MG21_1024K,
    "EFR32MG24": EFR32MG24,
    "EFR32MG24_1024K": EFR32MG24_1024K,
    "EFR32MG24_1536K": EFR32MG24_1536K,
    "EFR32MG26": EFR32MG26,
    "EFR32MG26_3200K": EFR32MG26_3200K,
}


def efr32_chip_by_name(name: str) -> Efr32ChipSpec:
    """Look up an EFR32 chip specification by canonical name or family alias."""
    chip = EFR32_CHIPS.get(name)
    if chip is None:
        known = ", ".join(EFR32_CHIPS)
        raise Efr32SpecError(f"unknown EFR32 chip {name!r} (expected one of: {known})")

    return chip


class Gbl3TagId(IntEnum):
    """Silicon Labs Gecko Bootloader v3 tag identifiers (UG489)."""

    HEADER = 0x03A617EB
    APP_INFO = 0xF40A0AF4
    SE_UPGRADE = 0x5EA617EB
    BOOTLOADER = 0xF50909F5

    PROG = 0xFE0101FE
    ERASEPROG = 0xFD0303FD
    PROG_LZ4 = 0xFD0505FD
    PROG_LZMA = 0xFD0707FD
    DELTA = 0xF80A0AF8
    DELTA_LZ4 = 0xF80B0BF8
    DELTA_LZMA = 0xF80C0CF8

    VERSION_DEPENDENCY = 0x76A617EB
    METADATA = 0xF60808F6
    SIGNATURE = 0xF70A0AF7
    CERTIFICATE_ECDSA_P256 = 0xF30B0BF3
    ENC_HEADER = 0xFB0505FB
    ENC_INIT = 0xFA0606FA
    ENC_GBL_DATA = 0xF90707F9

    END = 0xFC0404FC


FORBIDDEN_APP_TAG_IDS: Final[frozenset[Gbl3TagId]] = frozenset({Gbl3TagId.BOOTLOADER, Gbl3TagId.SE_UPGRADE})

_UNCOMPRESSED_PROGRAM_TAG_IDS: Final[frozenset[Gbl3TagId]] = frozenset({Gbl3TagId.PROG, Gbl3TagId.ERASEPROG})
_COMPRESSED_PROGRAM_TAG_IDS: Final[frozenset[Gbl3TagId]] = frozenset({Gbl3TagId.PROG_LZ4, Gbl3TagId.PROG_LZMA})
_PROGRAM_TAG_IDS: Final[frozenset[Gbl3TagId]] = _UNCOMPRESSED_PROGRAM_TAG_IDS | _COMPRESSED_PROGRAM_TAG_IDS


@dataclass(frozen=True)
class Gbl3Tag:
    """Raw parsed GBLv3 TLV tag."""

    tag_id: int
    payload: bytes


class GblTagProtocol(Protocol):
    """Structural interface compatible with raw Gbl3Tag and pygbl tag objects."""

    @property
    def tag_id(self) -> int: ...


def parse_gbl3_tags(data: Buffer, *, max_tags: int = MAX_GBL3_TAGS) -> tuple[Gbl3Tag, ...]:
    """Parse and CRC-validate a GBLv3 container into its ordered tag sequence."""
    if isinstance(max_tags, bool) or max_tags < 1:
        raise GblValidationError(f"max_tags must be a positive integer, got {max_tags!r}")

    mv = memoryview(data).cast("B")
    total = len(mv)
    if total < _TAG_HEADER.size:
        raise GblValidationError(f"GBL3 image too short: {total} bytes")

    tags: list[Gbl3Tag] = []
    pos = 0

    while pos < total:
        if pos + _TAG_HEADER.size > total:
            raise GblValidationError(f"truncated GBL3 tag header at offset 0x{pos:X} ({total - pos} bytes remaining)")

        tag_id, length = _TAG_HEADER.unpack_from(mv, pos)
        payload_start = pos + _TAG_HEADER.size
        payload_end = payload_start + length
        if payload_end > total:
            raise GblValidationError(
                f"truncated GBL3 tag 0x{tag_id:08X} at offset 0x{pos:X}: "
                f"needs {length} bytes, only {total - payload_start} available"
            )

        payload = bytes(mv[payload_start:payload_end])

        if not tags and tag_id != Gbl3TagId.HEADER:
            raise GblValidationError(f"first GBL3 tag must be HEADER (0x{Gbl3TagId.HEADER:08X}), got 0x{tag_id:08X}")
        if len(tags) >= max_tags:
            raise GblValidationError(f"GBL3 image exceeds {max_tags} tag limit")

        tags.append(Gbl3Tag(tag_id=tag_id, payload=payload))
        pos = payload_end

        if tag_id == Gbl3TagId.END:
            if length != 4:
                raise GblValidationError(f"GBL3 END tag must carry 4-byte CRC-32, got {length} bytes")

            trailing = mv[pos:]
            if trailing and any(b != 0xFF for b in trailing):
                raise GblValidationError(
                    f"GBL3 END tag at offset 0x{payload_start - _TAG_HEADER.size:X} "
                    f"followed by {len(trailing)} non-0xFF trailing bytes"
                )

            (stored_crc,) = _U32_LE.unpack(payload)
            expected_crc = zlib.crc32(mv[: pos - 4]) & 0xFFFFFFFF
            if stored_crc != expected_crc:
                raise GblValidationError(f"GBL3 CRC-32 mismatch: expected 0x{expected_crc:08X}, got 0x{stored_crc:08X}")

            break

    if not tags or tags[-1].tag_id != Gbl3TagId.END:
        raise GblValidationError("GBL3 image is missing terminating END tag")

    return tuple(tags)


def _extract_program_window(tag: Gbl3Tag | GblTagProtocol, tag_id: int) -> tuple[int, int]:
    if isinstance(tag, Gbl3Tag):
        if len(tag.payload) < 4:
            raise GblValidationError(
                f"GBL3 program tag 0x{tag_id:08X} payload too short for address ({len(tag.payload)} bytes)"
            )

        (address,) = _U32_LE.unpack_from(tag.payload, 0)
        return address, len(tag.payload) - 4

    address_obj: object = getattr(tag, "address", None)
    data_obj: object = getattr(tag, "data", None)
    if not isinstance(address_obj, int) or isinstance(address_obj, bool) or not isinstance(data_obj, Buffer):
        raise GblValidationError(f"program tag 0x{tag_id:08X} must expose Gbl3Tag.payload or pygbl (.address, .data)")

    return address_obj, len(memoryview(data_obj).cast("B"))


@dataclass(frozen=True)
class Gbl3ValidationReport:
    """Validation outcome for a GBLv3 image against an EFR32 chip memory map."""

    windows: tuple[tuple[int, int], ...]
    crc32_verified: bool
    has_compressed_program: bool
    unchecked: tuple[str, ...]
    structural_ok: bool = True
    authenticity_verified: bool = False

    @property
    def integrity_verified(self) -> bool:
        return self.crc32_verified


def validate_gbl3_for_chip(
    tags_or_bytes: Buffer | Sequence[Gbl3Tag | GblTagProtocol],
    chip: Efr32ChipSpec,
    *,
    allow_bootloader: bool = False,
    allow_se_upgrade: bool = False,
    max_tags: int = MAX_GBL3_TAGS,
) -> Gbl3ValidationReport:
    """Validate GBLv3 tags against chip flash bounds and return full validation context.

    Compressed program tags (LZ4/LZMA) only verify that their base address falls inside
    the application flash region; their decompressed write extents are reported in
    ``unchecked`` because decompression is not performed here.
    """
    if isinstance(max_tags, bool) or max_tags < 1:
        raise GblValidationError(f"max_tags must be a positive integer, got {max_tags!r}")

    crc32_verified = isinstance(tags_or_bytes, Buffer)
    tags: Sequence[Gbl3Tag | GblTagProtocol]
    if isinstance(tags_or_bytes, Buffer):
        tags = parse_gbl3_tags(tags_or_bytes, max_tags=max_tags)
    else:
        if len(tags_or_bytes) > max_tags:
            raise GblValidationError(f"{chip.name}: GBL3 tag sequence exceeds {max_tags} tag limit")
        tags = tags_or_bytes

    windows: list[tuple[int, int]] = []
    has_bootloader = False
    has_se_upgrade = False
    has_compressed_program = False
    has_signature = False
    has_encryption = False
    has_encrypted_data = False
    has_delta = False

    for tag in tags:
        raw_tag_id = tag.tag_id
        if isinstance(raw_tag_id, bool) or not isinstance(raw_tag_id, int):
            raise GblValidationError(f"invalid GBL3 tag_id {raw_tag_id!r}")
        tag_id = int(raw_tag_id)

        if tag_id == Gbl3TagId.BOOTLOADER:
            if not allow_bootloader:
                raise GblValidationError(
                    f"{chip.name}: GBL image contains BOOTLOADER tag (0x{tag_id:08X}), rejected for app updates"
                )
            has_bootloader = True

        if tag_id == Gbl3TagId.SE_UPGRADE:
            if not allow_se_upgrade:
                raise GblValidationError(
                    f"{chip.name}: GBL image contains SE_UPGRADE tag (0x{tag_id:08X}), rejected for app updates"
                )
            has_se_upgrade = True

        if tag_id in (Gbl3TagId.SIGNATURE, Gbl3TagId.CERTIFICATE_ECDSA_P256):
            has_signature = True
        if tag_id in (Gbl3TagId.ENC_HEADER, Gbl3TagId.ENC_INIT, Gbl3TagId.ENC_GBL_DATA):
            has_encryption = True
        if tag_id == Gbl3TagId.ENC_GBL_DATA:
            has_encrypted_data = True
        if tag_id in (Gbl3TagId.DELTA, Gbl3TagId.DELTA_LZ4, Gbl3TagId.DELTA_LZMA):
            has_delta = True

        if tag_id not in _PROGRAM_TAG_IDS:
            continue

        address, size = _extract_program_window(tag, tag_id)
        if tag_id in _UNCOMPRESSED_PROGRAM_TAG_IDS:
            if size == 0 or address < chip.app_start or address >= chip.app_end or address + size > chip.app_end:
                raise GblValidationError(
                    f"{chip.name}: GBL program window 0x{address:08X}..0x{address + size:08X} "
                    f"falls outside app region 0x{chip.app_start:08X}..0x{chip.app_end:08X}"
                )
        else:
            has_compressed_program = True
            if not chip.app_start <= address < chip.app_end:
                raise GblValidationError(
                    f"{chip.name}: compressed GBL base 0x{address:08X} "
                    f"falls outside app region 0x{chip.app_start:08X}..0x{chip.app_end:08X}"
                )

        windows.append((address, size))

    if not windows and not (has_bootloader or has_se_upgrade or has_encrypted_data):
        raise GblValidationError(f"{chip.name}: GBL image contains no program tags")

    unchecked: list[str] = []
    if not crc32_verified:
        unchecked.append("container_crc32")
    if has_compressed_program:
        unchecked.append("compressed_program_write_extents")
    if has_encryption:
        unchecked.append("encrypted_payload_decryption")
    if has_delta:
        unchecked.append("delta_patch_write_extents")

    unchecked.append("ecdsa_p256_signature" if has_signature else "image_authenticity")

    return Gbl3ValidationReport(
        windows=tuple(windows),
        crc32_verified=crc32_verified,
        has_compressed_program=has_compressed_program,
        unchecked=tuple(unchecked),
    )


def extract_gbl3_metadata(data: Buffer, *, max_tags: int = MAX_GBL3_TAGS) -> tuple[bytes, ...]:
    """Extract raw opaque payloads of all ``Gbl3TagId.METADATA`` (0xF60808F6) tags in a GBLv3 image."""
    tags = parse_gbl3_tags(data, max_tags=max_tags)
    return tuple(tag.payload for tag in tags if tag.tag_id == Gbl3TagId.METADATA)


NABUCASA_FW_TYPE_ALIASES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "ncp-uart-hw": "zigbee_ncp",
        "ncp-uart-sw": "zigbee_ncp",
        "rcp-uart-802154": "multipan",
        "ot-rcp": "openthread_rcp",
        "z-wave": "zwave_ncp",
        "gecko-bootloader": "bootloader",
    }
)


@dataclass(frozen=True, slots=True)
class NabuCasaGblMetadata:
    """Parsed Nabu Casa GBLv3 JSON metadata (metadata_version 1 or 2)."""

    metadata_version: int
    fw_type: str
    raw_fw_type: str
    fw_version: str | None = None
    sdk_version: str | None = None
    baudrate: int | None = None
    raw: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.raw, MappingProxyType):
            object.__setattr__(self, "raw", MappingProxyType(dict(self.raw)))


def normalize_nabucasa_fw_type(fw_type: str) -> str:
    """Normalize legacy or alias Nabu Casa GBL firmware type names."""
    stripped = fw_type.strip()
    return NABUCASA_FW_TYPE_ALIASES.get(stripped.lower(), stripped)


def _optional_non_empty_str(mapping: Mapping[str, object], key: str) -> str | None:
    value = mapping.get(key)
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _optional_positive_int(mapping: Mapping[str, object], key: str) -> int | None:
    value = mapping.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def parse_nabucasa_gbl_metadata(data: Buffer, *, max_tags: int = MAX_GBL3_TAGS) -> NabuCasaGblMetadata | None:
    """Parse the first Nabu Casa JSON metadata tag (metadata_version 1 or 2) from a GBLv3 image."""
    for raw_payload in extract_gbl3_metadata(data, max_tags=max_tags):
        try:
            parsed: object = json.loads(raw_payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if not isinstance(parsed, dict):
            continue
        version = parsed.get("metadata_version")
        if isinstance(version, bool) or not isinstance(version, int) or version not in (1, 2):
            continue
        raw_fw_type = parsed.get("fw_type")
        if not isinstance(raw_fw_type, str) or not raw_fw_type.strip():
            continue
        raw_map: dict[str, object] = {str(k): v for k, v in parsed.items()}
        return NabuCasaGblMetadata(
            metadata_version=version,
            fw_type=normalize_nabucasa_fw_type(raw_fw_type),
            raw_fw_type=raw_fw_type,
            fw_version=_optional_non_empty_str(raw_map, "fw_version"),
            sdk_version=_optional_non_empty_str(raw_map, "sdk_version"),
            baudrate=_optional_positive_int(raw_map, "baudrate"),
            raw=MappingProxyType(raw_map),
        )
    return None


def inspect_gbl3_for_chip(
    tags_or_bytes: Buffer | Sequence[Gbl3Tag | GblTagProtocol],
    chip: Efr32ChipSpec,
    *,
    allow_bootloader: bool = False,
    allow_se_upgrade: bool = False,
    max_tags: int = MAX_GBL3_TAGS,
) -> Gbl3ValidationReport:
    """Alias for ``validate_gbl3_for_chip`` preserving full validation context."""
    return validate_gbl3_for_chip(
        tags_or_bytes,
        chip,
        allow_bootloader=allow_bootloader,
        allow_se_upgrade=allow_se_upgrade,
        max_tags=max_tags,
    )
