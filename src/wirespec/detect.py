# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Firmware image container and format detection."""

from __future__ import annotations

import io
import json
import lzma
import struct
import zipfile
import zlib
from collections.abc import Buffer
from enum import StrEnum
from typing import Final

from .efr32 import Gbl3TagId
from .esp import APP_DESC_MAGIC, ESP_IMAGE_MAGIC
from .mcuboot import MCUBOOT_HEADER_SIZE, MCUBOOT_MAGIC

__all__ = [
    "ESP_IMAGE_CHIP_IDS",
    "FirmwareFormat",
    "detect_format",
]

ESP_IMAGE_CHIP_IDS: Final[frozenset[int]] = frozenset({0, 2, 5, 9, 12, 13, 16, 18, 20, 23, 25, 28, 31, 32})

_GBL3_MAGIC_LE: Final = struct.pack("<I", Gbl3TagId.HEADER)
_MCUBOOT_MAGIC_LE: Final = struct.pack("<I", MCUBOOT_MAGIC)

_U16_LE: Final = struct.Struct("<H")
_U32_LE: Final = struct.Struct("<I")

_MAX_MANIFEST_BYTES: Final = 1_048_576
_MAX_ZIP_ENTRIES: Final = 1024
_MAX_ZIP_CD_BYTES: Final = 1_048_576
_MAX_ZIP_COMMENT: Final = 65_535
_MAX_JSON_DEPTH: Final = 32

_ZIP_EOCD_STRUCT: Final = struct.Struct("<4sHHHHIIH")
_ZIP64_LOCATOR_STRUCT: Final = struct.Struct("<4sIQI")
_ZIP64_EOCD_STRUCT: Final = struct.Struct("<4sQHHIIQQQQ")
_ZIP_CD_LENS: Final = struct.Struct("<HHH")

_ASCII_WS_BYTES: Final[frozenset[int]] = frozenset({0x20, 0x09, 0x0D, 0x0A})
_IHEX_RECORD_TYPES: Final[frozenset[int]] = frozenset({0, 1, 2, 3, 4, 5})

_ZIP_ERRORS: Final = (
    zipfile.BadZipFile,
    OSError,
    UnicodeDecodeError,
    ValueError,
    KeyError,
    TypeError,
    RuntimeError,
    NotImplementedError,
    EOFError,
    RecursionError,
    zlib.error,
    lzma.LZMAError,
)


class FirmwareFormat(StrEnum):
    """Detected firmware container or image format."""

    GBL3 = "gbl3"
    MCUBOOT = "mcuboot"
    MCUMGR_ZIP = "mcumgr_zip"
    ESP_APP = "esp_app"
    ESP_FULL = "esp_full"
    ELF = "elf"
    IHEX = "ihex"
    RAW_BIN = "raw_bin"


def _loads_json_bounded(text: str, *, max_depth: int = _MAX_JSON_DEPTH) -> object:
    depth = 0
    in_string = False
    escaped = False

    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})")
        elif ch in "}]" and depth > 0:
            depth -= 1

    try:
        return json.loads(text)
    except RecursionError as err:
        raise ValueError(f"JSON nesting depth exceeds limit ({max_depth})") from err


def _validate_zip_directory_bounds(
    data: Buffer,
    *,
    max_entries: int = _MAX_ZIP_ENTRIES,
    max_cd_bytes: int = _MAX_ZIP_CD_BYTES,
) -> None:
    mv = memoryview(data).cast("B")
    total_len = len(mv)
    tail_start = max(0, total_len - (_MAX_ZIP_COMMENT + 22))
    tail = bytes(mv[tail_start:])

    eocd_off: int | None = None
    disk_entries = 0
    total_entries = 0
    cd_size = 0
    cd_offset = 0
    search_end = len(tail)

    while True:
        idx = tail.rfind(b"PK\x05\x06", 0, search_end)
        if idx == -1:
            break

        if idx + 22 <= len(tail):
            _, _, _, disk_entries, total_entries, cd_size, cd_offset, comment_len = _ZIP_EOCD_STRUCT.unpack_from(
                tail, idx
            )
            candidate_off = tail_start + idx
            if candidate_off + 22 + comment_len == total_len:
                eocd_off = candidate_off
                break

        search_end = idx

    if eocd_off is None:
        raise ValueError("malformed MCUmgr ZIP: missing end-of-central-directory record")

    if disk_entries == 0xFFFF or total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
        loc_off = eocd_off - 20
        if loc_off < 0 or bytes(mv[loc_off : loc_off + 4]) != b"PK\x06\x07":
            raise ValueError("malformed MCUmgr ZIP: missing ZIP64 EOCD locator")

        _, _, z64_off, _ = _ZIP64_LOCATOR_STRUCT.unpack_from(mv, loc_off)
        if z64_off > loc_off - 56 or bytes(mv[z64_off : z64_off + 4]) != b"PK\x06\x06":
            raise ValueError("malformed MCUmgr ZIP: invalid ZIP64 EOCD record")

        _, _, _, _, _, _, disk_entries, total_entries, cd_size, cd_offset = _ZIP64_EOCD_STRUCT.unpack_from(mv, z64_off)

    if disk_entries > max_entries or total_entries > max_entries:
        raise ValueError(f"MCUmgr ZIP exceeds {max_entries} entry limit ({max(disk_entries, total_entries)} entries)")
    if cd_size > max_cd_bytes:
        raise ValueError(f"MCUmgr ZIP central directory exceeds {max_cd_bytes} byte limit ({cd_size} bytes)")
    if cd_offset + cd_size > eocd_off:
        raise ValueError("malformed MCUmgr ZIP: central directory extends past EOCD")

    pos = cd_offset
    cd_end = cd_offset + cd_size
    cd_count = 0

    while pos < cd_end:
        if pos + 46 > cd_end or bytes(mv[pos : pos + 4]) != b"PK\x01\x02":
            raise ValueError("malformed MCUmgr ZIP: invalid central directory header")

        cd_count += 1
        if cd_count > max_entries:
            raise ValueError(f"MCUmgr ZIP exceeds {max_entries} entry limit")

        fname_len, extra_len, comment_len = _ZIP_CD_LENS.unpack_from(mv, pos + 28)
        pos += 46 + fname_len + extra_len + comment_len

    if pos != cd_end:
        raise ValueError("malformed MCUmgr ZIP: truncated central directory")


def _is_mcumgr_zip(mv: memoryview) -> bool:
    try:
        _validate_zip_directory_bounds(mv)

        with zipfile.ZipFile(io.BytesIO(mv)) as zf:
            infolist = zf.infolist()
            if len(infolist) > _MAX_ZIP_ENTRIES:
                return False

            names = {info.filename for info in infolist}
            if "manifest.json" not in names:
                return False

            manifest_info = zf.getinfo("manifest.json")
            if manifest_info.file_size > _MAX_MANIFEST_BYTES:
                return False

            with zf.open(manifest_info) as mf:
                raw_manifest = mf.read(_MAX_MANIFEST_BYTES + 1)
            if len(raw_manifest) > _MAX_MANIFEST_BYTES:
                return False

            manifest = _loads_json_bounded(raw_manifest.decode("utf-8"))
            if not isinstance(manifest, dict):
                return False

            files = manifest.get("files")
            if not isinstance(files, list) or len(files) > _MAX_ZIP_ENTRIES:
                return False

            for item in files:
                if not isinstance(item, dict):
                    continue
                fname = item.get("file")
                if not isinstance(fname, str) or not fname.lower().endswith(".bin") or fname not in names:
                    continue

                with zf.open(fname) as member:
                    if member.read(4) == _MCUBOOT_MAGIC_LE:
                        return True
    except _ZIP_ERRORS:
        return False

    return False


def _has_valid_esp_header(mv: memoryview, offset: int) -> bool:
    if offset + 24 > len(mv):
        return False
    if mv[offset] != ESP_IMAGE_MAGIC or mv[offset + 1] == 0:
        return False

    (chip_id,) = _U16_LE.unpack_from(mv, offset + 12)
    return chip_id in ESP_IMAGE_CHIP_IDS and mv[offset + 23] in (0, 1)


def _is_ihex(mv: memoryview) -> bool:
    pos = 0
    total = len(mv)
    while pos < total and mv[pos] in _ASCII_WS_BYTES:
        pos += 1
    if pos >= total or mv[pos] != 0x3A:
        return False

    window = bytes(mv[pos : pos + 600])
    nl = window.find(b"\n")
    line_bytes = window if nl == -1 else window[:nl]
    body_bytes = line_bytes[1:].rstrip(b"\r \t")
    if len(body_bytes) < 10 or len(body_bytes) % 2 != 0:
        return False

    try:
        body = body_bytes.decode("ascii")
    except UnicodeDecodeError:
        return False

    if any(ch.isspace() for ch in body):
        return False

    try:
        rec = bytes.fromhex(body)
    except ValueError:
        return False

    return len(rec) == rec[0] + 5 and rec[3] in _IHEX_RECORD_TYPES and (sum(rec) & 0xFF) == 0


def detect_format(data: Buffer) -> FirmwareFormat:
    """Identify firmware image or archive format from its leading headers."""
    mv = memoryview(data).cast("B")
    head4 = bytes(mv[:4])

    if len(mv) >= 16 and head4 == _GBL3_MAGIC_LE:
        return FirmwareFormat.GBL3

    if len(mv) >= MCUBOOT_HEADER_SIZE and head4 == _MCUBOOT_MAGIC_LE:
        (hdr_size,) = _U16_LE.unpack_from(mv, 8)
        (img_size,) = _U32_LE.unpack_from(mv, 12)
        if hdr_size >= MCUBOOT_HEADER_SIZE and hdr_size + img_size <= len(mv):
            return FirmwareFormat.MCUBOOT

    if len(mv) >= 4 and head4 == b"PK\x03\x04" and _is_mcumgr_zip(mv):
        return FirmwareFormat.MCUMGR_ZIP

    if len(mv) >= 4 and head4 == b"\x7fELF":
        return FirmwareFormat.ELF

    if len(mv) >= 0x8020 and bytes(mv[0x8000:0x8002]) == b"\xaa\x50":
        for boot_off in (0x0, 0x1000, 0x2000):
            if boot_off > 0 and bytes(mv[:boot_off]) != b"\xff" * boot_off:
                continue
            if not _has_valid_esp_header(mv, boot_off):
                continue
            if boot_off == 0 and _U32_LE.unpack_from(mv, 0x20)[0] == APP_DESC_MAGIC:
                continue

            return FirmwareFormat.ESP_FULL

    if _has_valid_esp_header(mv, 0):
        return FirmwareFormat.ESP_APP

    if _is_ihex(mv):
        return FirmwareFormat.IHEX

    return FirmwareFormat.RAW_BIN
