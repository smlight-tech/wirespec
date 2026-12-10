# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Read-only stdio MCP server exposing wirespec silicon specs, framers, and validators."""

from __future__ import annotations

import argparse
import errno
import hashlib
import io
import json
import lzma
import os
import stat
import struct
import sys
import zipfile
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TextIO

from . import __version__
from .detect import FirmwareFormat, _loads_json_bounded, _validate_zip_directory_bounds, detect_format
from .efr32 import EFR32_CHIPS, Efr32SpecError, Gbl3TagId, parse_gbl3_tags, validate_gbl3_for_chip
from .esp import (
    APP_DESC_MAGIC,
    APP_DESC_OFFSET,
    BOOTLOADER_DESC_MAGIC,
    ESP_IMAGE_MAGIC,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_SIZE,
    AppDescSpecError,
    EspSpecError,
    parse_app_description,
    parse_partition_table,
)
from .mcuboot import (
    TLV_INFO_MAGIC,
    TLV_PROT_INFO_MAGIC,
    McubootError,
    McubootImage,
    McubootTlvType,
    parse_mcuboot_image,
)
from .sbl import contains_range, decode_packet, encode_packet
from .sbl_f2 import (
    TI_CHIPS_BY_NAME,
    CcfgValidationError,
    SblCommand,
    TiChipSpec,
    validate_ccfg,
)

__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "ENV_ALLOWED_ROOTS",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "dispatch",
    "handle_line",
    "main",
    "resolve_allowed_roots",
    "serve",
]

ENV_ALLOWED_ROOTS: Final = "WIRESPEC_ALLOWED_ROOTS"
SUPPORTED_PROTOCOL_VERSIONS: Final[tuple[str, ...]] = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION: Final = SUPPORTED_PROTOCOL_VERSIONS[0]

_MAX_FILE_BYTES: Final = 64 * 1024 * 1024
_MAX_ZIP_MANIFEST_BYTES: Final = 1_048_576
_MAX_ZIP_ENTRIES: Final = 1024
_MAX_LINE_BYTES: Final = 1_048_576
_MAX_IHEX_RECORDS: Final = 500_000
_MAX_IHEX_SEGMENTS: Final = 4096

_U16_LE: Final = struct.Struct("<H")
_U32_LE: Final = struct.Struct("<I")
_ESP_COMMON_HDR: Final = struct.Struct("<BBBBI")
_ELF_HDR_LE: Final = struct.Struct("<HH")
_ELF_HDR_BE: Final = struct.Struct(">HH")

_GBL3_PROGRAM_TAG_IDS: Final[frozenset[int]] = frozenset(
    {
        Gbl3TagId.PROG,
        Gbl3TagId.ERASEPROG,
        Gbl3TagId.PROG_LZ4,
        Gbl3TagId.PROG_LZMA,
    }
)


@dataclass(frozen=True)
class _EspProfileSpec:
    name: str
    chip_id: int
    bootloader_offset: int


_ESP_PROFILES: Final[dict[str, _EspProfileSpec]] = {
    "ESP32": _EspProfileSpec("ESP32", chip_id=0, bootloader_offset=0x1000),
    "ESP32-S2": _EspProfileSpec("ESP32-S2", chip_id=2, bootloader_offset=0x1000),
    "ESP32-C3": _EspProfileSpec("ESP32-C3", chip_id=5, bootloader_offset=0x0000),
    "ESP32-S3": _EspProfileSpec("ESP32-S3", chip_id=9, bootloader_offset=0x0000),
    "ESP32-C6": _EspProfileSpec("ESP32-C6", chip_id=13, bootloader_offset=0x0000),
    "ESP32-H2": _EspProfileSpec("ESP32-H2", chip_id=16, bootloader_offset=0x0000),
}

_ESP_CHIP_NAMES_BY_ID: Final[dict[int, str]] = {
    0: "ESP32",
    2: "ESP32-S2",
    5: "ESP32-C3",
    9: "ESP32-S3",
    12: "ESP32-C2",
    13: "ESP32-C6",
    16: "ESP32-H2",
    18: "ESP32-P4",
}

_EFR32_PROFILES_UPPER: Final[dict[str, str]] = {name.upper(): name for name in EFR32_CHIPS}
_TI_PROFILES_UPPER: Final[dict[str, str]] = {name.upper(): name for name in TI_CHIPS_BY_NAME}


class _JsonRpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class _ParsedIhex:
    line_count: int
    record_count: int
    record_types: dict[str, int]
    segments: tuple[tuple[int, bytes], ...]
    extents: tuple[tuple[int, int], ...]
    total_bytes: int
    start_addr: int | None
    end_addr: int | None
    gap_count: int
    has_eof: bool


def resolve_allowed_roots(
    cli_roots: Sequence[str | Path] = (),
    *,
    include_env: bool = True,
) -> tuple[Path, ...]:
    """Resolve explicit CLI/environment root directories for confined file inspection."""
    raw_entries: list[str | Path] = list(cli_roots)
    if include_env:
        env_raw = os.environ.get(ENV_ALLOWED_ROOTS, "")
        if env_raw:
            raw_entries.extend(part for part in env_raw.split(os.pathsep) if part.strip())

    roots: list[Path] = []
    seen: set[Path] = set()
    for entry in raw_entries:
        text = str(entry).strip()
        if not text:
            raise ValueError("allowed root path must not be empty")

        resolved = Path(text).expanduser().resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)

    return tuple(roots)


def _select_confined_root(raw_path: str, allowed_roots: tuple[Path, ...]) -> tuple[Path, Path]:
    candidate = Path(os.path.abspath(os.path.expanduser(raw_path)))

    for root in allowed_roots:
        if candidate == root:
            raise IsADirectoryError(f"path is a directory: {raw_path}")
        if candidate.is_relative_to(root):
            return root, candidate.relative_to(root)

    raise PermissionError(f"access denied: {raw_path!r} is outside configured allowed roots")


def _read_confined_file(path: object, allowed_roots: tuple[Path, ...]) -> tuple[str, bytes]:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")
    if "\x00" in path:
        raise ValueError("path must not contain NUL bytes")
    if not allowed_roots:
        raise PermissionError(f"file access disabled: pass --allow-root or set {ENV_ALLOWED_ROOTS}")

    root, rel = _select_confined_root(path, allowed_roots)
    if not rel.parts:
        raise IsADirectoryError(f"path is a directory: {path}")

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_cloexec = getattr(os, "O_CLOEXEC", 0)
    o_nonblock = getattr(os, "O_NONBLOCK", 0)

    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise PermissionError(
            "confined file access requires OS descriptor-relative open() with O_NOFOLLOW and O_DIRECTORY"
        )

    dir_flags = os.O_RDONLY | o_dir | o_nofollow | o_cloexec
    file_flags = os.O_RDONLY | o_nofollow | o_nonblock | o_cloexec
    cur_fd = -1
    file_fd = -1

    try:
        cur_fd = os.open(root, dir_flags)

        for part in rel.parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as err:
                if err.errno == errno.ELOOP:
                    raise PermissionError(f"symlinks are not permitted inside allowed roots: {path}") from err

                if (
                    err.errno == errno.ENOTDIR
                    and os.stat in os.supports_dir_fd
                    and os.stat in os.supports_follow_symlinks
                ):
                    try:
                        lst = os.stat(part, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError:
                        lst = None
                    if lst is not None and stat.S_ISLNK(lst.st_mode):
                        raise PermissionError(f"symlinks are not permitted inside allowed roots: {path}") from err

                raise
            finally:
                os.close(cur_fd)
                cur_fd = -1

            cur_fd = next_fd

        try:
            file_fd = os.open(rel.parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as err:
            if err.errno == errno.ELOOP:
                raise PermissionError(f"symlinks are not permitted inside allowed roots: {path}") from err
            if err.errno == errno.EISDIR:
                raise IsADirectoryError(f"path is a directory: {path}") from err
            raise
        finally:
            os.close(cur_fd)
            cur_fd = -1

        st = os.fstat(file_fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"path is a directory: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"path is not a regular file: {path}")
        if st.st_size > _MAX_FILE_BYTES:
            raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte limit: {st.st_size} bytes")

        with os.fdopen(file_fd, "rb") as fh:
            file_fd = -1
            data = fh.read(_MAX_FILE_BYTES + 1)
    finally:
        if cur_fd != -1:
            os.close(cur_fd)
        if file_fd != -1:
            os.close(file_fd)

    if len(data) > _MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {_MAX_FILE_BYTES} byte limit")

    return path, data


def _parse_ihex_stdlib(data: bytes) -> _ParsedIhex:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as err:
        raise ValueError("Intel HEX contains non-ASCII bytes") from err

    lines = text.splitlines()
    record_count = 0
    type_counts: dict[int, int] = {}
    base_addr = 0
    raw_chunks: list[tuple[int, int, bytes]] = []
    has_eof = False

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        if has_eof:
            raise ValueError(f"Intel HEX data after EOF record on line {lineno}")
        if not stripped.startswith(":"):
            raise ValueError(f"Intel HEX line {lineno} does not start with ':'")

        body = stripped[1:]
        if len(body) < 10 or len(body) % 2 != 0 or any(ch.isspace() for ch in body):
            raise ValueError(f"Intel HEX line {lineno} has malformed record length")

        try:
            rec = bytes.fromhex(body)
        except ValueError as err:
            raise ValueError(f"Intel HEX line {lineno} contains invalid hex") from err

        byte_count = rec[0]
        if len(rec) != byte_count + 5:
            raise ValueError(f"Intel HEX line {lineno} byte count mismatch: header {byte_count}, got {len(rec) - 5}")
        if (sum(rec) & 0xFF) != 0:
            raise ValueError(f"Intel HEX line {lineno} checksum mismatch")

        addr16 = (rec[1] << 8) | rec[2]
        rec_type = rec[3]
        payload = rec[4:-1]

        record_count += 1
        if record_count > _MAX_IHEX_RECORDS:
            raise ValueError(f"Intel HEX exceeds {_MAX_IHEX_RECORDS} record limit")
        type_counts[rec_type] = type_counts.get(rec_type, 0) + 1

        if rec_type == 0x00:
            raw_chunks.append((base_addr + addr16, record_count, payload))
        elif rec_type == 0x01:
            if byte_count != 0 or addr16 != 0:
                raise ValueError(f"Intel HEX EOF record on line {lineno} must have 0 data bytes and address 0x0000")
            has_eof = True
        elif rec_type == 0x02:
            if byte_count != 2:
                raise ValueError(f"Intel HEX ESA record on line {lineno} must have 2 data bytes")
            base_addr = ((payload[0] << 8) | payload[1]) << 4
        elif rec_type == 0x03:
            if byte_count != 4:
                raise ValueError(f"Intel HEX SSA record on line {lineno} must have 4 data bytes")
        elif rec_type == 0x04:
            if byte_count != 2:
                raise ValueError(f"Intel HEX ELA record on line {lineno} must have 2 data bytes")
            base_addr = ((payload[0] << 8) | payload[1]) << 16
        elif rec_type == 0x05:
            if byte_count != 4:
                raise ValueError(f"Intel HEX SLA record on line {lineno} must have 4 data bytes")
        else:
            raise ValueError(f"unsupported Intel HEX record type 0x{rec_type:02X} on line {lineno}")

    raw_chunks.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, bytearray]] = []

    for addr, _, chunk in raw_chunks:
        if not chunk:
            continue

        if not merged:
            merged.append((addr, bytearray(chunk)))
            continue

        prev_start, prev_buf = merged[-1]
        prev_end = prev_start + len(prev_buf)
        if addr == prev_end:
            prev_buf.extend(chunk)
        elif addr < prev_end:
            raise ValueError(f"overlapping Intel HEX data at 0x{addr:08X}")
        else:
            if len(merged) >= _MAX_IHEX_SEGMENTS:
                raise ValueError(f"Intel HEX exceeds {_MAX_IHEX_SEGMENTS} segment limit")
            merged.append((addr, bytearray(chunk)))

    segments = tuple((start, bytes(buf)) for start, buf in merged)
    extents = tuple((start, start + len(buf)) for start, buf in segments)
    total_bytes = sum(len(buf) for _, buf in segments)
    start_addr = extents[0][0] if extents else None
    end_addr = extents[-1][1] if extents else None
    record_types = {f"0x{rt:02X}": cnt for rt, cnt in sorted(type_counts.items())}

    return _ParsedIhex(
        line_count=len(lines),
        record_count=record_count,
        record_types=record_types,
        segments=segments,
        extents=extents,
        total_bytes=total_bytes,
        start_addr=start_addr,
        end_addr=end_addr,
        gap_count=max(0, len(extents) - 1),
        has_eof=has_eof,
    )


def _mcuboot_tlv_name(tlv_type: int) -> str:
    try:
        return McubootTlvType(tlv_type).name
    except ValueError:
        return f"0x{tlv_type:02X}"


def _inspect_mcuboot(data: bytes) -> dict[str, object]:
    img = parse_mcuboot_image(data, verify_sha256=False)
    hdr = img.header
    hash_end = hdr.hdr_size + hdr.img_size + hdr.protect_tlv_size

    if img.sha256 is None:
        sha256_status = "absent"
        sha256_valid: bool | None = None
    else:
        computed = hashlib.sha256(memoryview(data)[:hash_end]).digest()
        matches = computed == img.sha256
        sha256_status = "valid" if matches else "mismatch"
        sha256_valid = matches

    tlv_magics: list[str] = []
    if hdr.protect_tlv_size > 0:
        tlv_magics.append(f"0x{TLV_PROT_INFO_MAGIC:04X}")
    if hash_end < len(data):
        tlv_magics.append(f"0x{TLV_INFO_MAGIC:04X}")

    ver = hdr.version
    return {
        "ih_ver": {
            "major": ver.major,
            "minor": ver.minor,
            "revision": ver.revision,
            "build_num": ver.build_num,
            "string": f"{ver.major}.{ver.minor}.{ver.revision}+{ver.build_num}",
        },
        "ih_hdr_size": hdr.hdr_size,
        "ih_img_size": hdr.img_size,
        "ih_protect_tlv_size": hdr.protect_tlv_size,
        "ih_flags": hdr.flags,
        "ih_load_addr": f"0x{hdr.load_addr:08X}",
        "tlv_magics": tlv_magics,
        "protected_tlv_types": [_mcuboot_tlv_name(t.tlv_type) for t in img.protected_tlvs],
        "tlv_types": [_mcuboot_tlv_name(t.tlv_type) for t in img.tlvs],
        "sha256_status": sha256_status,
        "sha256_valid": sha256_valid,
    }


def _parse_esp_common_header(data: bytes, offset: int) -> dict[str, object]:
    magic, segment_count, spi_mode, spi_speed_size, entry_addr = _ESP_COMMON_HDR.unpack_from(data, offset)
    (chip_id,) = _U16_LE.unpack_from(data, offset + 12)
    append_digest = data[offset + 23]
    is_bootloader = offset + APP_DESC_OFFSET < len(data) and data[offset + APP_DESC_OFFSET] == BOOTLOADER_DESC_MAGIC

    return {
        "magic": f"0x{magic:02X}",
        "segment_count": segment_count,
        "spi_mode": spi_mode,
        "spi_speed_size": spi_speed_size,
        "entry_addr": f"0x{entry_addr:08X}",
        "chip_id": chip_id,
        "chip_name": _ESP_CHIP_NAMES_BY_ID.get(chip_id),
        "append_digest": bool(append_digest),
        "is_bootloader": is_bootloader,
    }


def _inspect_esp_app_payload(data: bytes) -> dict[str, object]:
    info = _parse_esp_common_header(data, 0)

    try:
        desc = parse_app_description(data)
        info["app_description"] = {
            "version": desc.version,
            "project_name": desc.project_name,
            "compile_time": desc.compile_time,
            "compile_date": desc.compile_date,
            "idf_version": desc.idf_version,
        }
    except AppDescSpecError:
        info["app_description"] = None

    return info


def _find_esp_boot_offset(data: bytes) -> int | None:
    for boot_off in (0x0, 0x1000, 0x2000):
        if boot_off > 0 and data[:boot_off] != b"\xff" * boot_off:
            continue
        if boot_off + 24 > len(data) or data[boot_off] != ESP_IMAGE_MAGIC or data[boot_off + 1] == 0:
            continue
        if boot_off == 0 and len(data) >= 0x24 and _U32_LE.unpack_from(data, 0x20)[0] == APP_DESC_MAGIC:
            continue

        return boot_off

    return None


def _inspect_esp_full(data: bytes) -> dict[str, object]:
    boot_offset = _find_esp_boot_offset(data)
    if boot_offset is None:
        raise ValueError("cannot locate ESP bootloader header in full flash image")

    info = _parse_esp_common_header(data, boot_offset)
    info["boot_offset"] = boot_offset

    if len(data) < PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE:
        raise ValueError("full ESP flash image truncated before partition table")

    table = parse_partition_table(data[PARTITION_TABLE_OFFSET : PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE])
    info["partition_table"] = {
        "partitions": [part.describe() for part in table.partitions],
        "ota_slots": [slot.label for slot in table.ota_slots],
        "md5_verified": table.md5_verified,
        "end": table.end,
    }

    first_app = table.ota_slots[0] if table.ota_slots else table.factory
    if first_app is not None:
        if first_app.offset + 24 <= len(data):
            info["first_ota_slot"] = {
                "label": first_app.label,
                "offset": first_app.offset,
                "truncated": False,
                "header": _inspect_esp_app_payload(data[first_app.offset :]),
            }
        else:
            info["first_ota_slot"] = {
                "label": first_app.label,
                "offset": first_app.offset,
                "truncated": True,
                "header": None,
            }

    return info


def _inspect_gbl3(data: bytes) -> dict[str, object]:
    tags = parse_gbl3_tags(data)
    tag_summaries: list[dict[str, object]] = []
    app_version: int | None = None
    bootloader_size = 0
    app_size = 0
    program_windows: list[dict[str, object]] = []

    for tag in tags:
        try:
            tag_name = Gbl3TagId(tag.tag_id).name
        except ValueError:
            tag_name = f"UNKNOWN_0x{tag.tag_id:08X}"

        tag_summaries.append({"tag_id": f"0x{tag.tag_id:08X}", "name": tag_name, "length": len(tag.payload)})

        if tag.tag_id == Gbl3TagId.APP_INFO and len(tag.payload) >= 28:
            (raw_ver,) = _U32_LE.unpack_from(tag.payload, 4)
            app_version = int(raw_ver)

        if tag.tag_id == Gbl3TagId.BOOTLOADER:
            bootloader_size += max(0, len(tag.payload) - 8)

        if tag.tag_id in _GBL3_PROGRAM_TAG_IDS:
            prog_len = max(0, len(tag.payload) - 4)
            app_size += prog_len
            if len(tag.payload) >= 4:
                (addr,) = _U32_LE.unpack_from(tag.payload, 0)
                program_windows.append({"address": f"0x{addr:08X}", "size": prog_len})

    return {
        "tags": tag_summaries,
        "app_version": app_version,
        "bootloader_size": bootloader_size,
        "app_size": app_size,
        "program_windows": program_windows,
    }


def _inspect_ihex(data: bytes) -> dict[str, object]:
    parsed = _parse_ihex_stdlib(data)

    return {
        "parser": "stdlib",
        "line_count": parsed.line_count,
        "record_count": parsed.record_count,
        "record_types": parsed.record_types,
        "extents": [[st, en] for st, en in parsed.extents],
        "total_bytes": parsed.total_bytes,
        "start_addr": parsed.start_addr,
        "end_addr": parsed.end_addr,
        "gap_count": parsed.gap_count,
        "has_eof": parsed.has_eof,
    }


def _inspect_elf(data: bytes) -> dict[str, object]:
    ei_class = data[4] if len(data) > 4 else None
    ei_data = data[5] if len(data) > 5 else None
    e_type: int | None = None
    e_machine: int | None = None

    if len(data) >= 20 and ei_data in (1, 2):
        hdr_struct = _ELF_HDR_LE if ei_data == 1 else _ELF_HDR_BE
        e_type_val, e_machine_val = hdr_struct.unpack_from(data, 16)
        e_type = int(e_type_val)
        e_machine = int(e_machine_val)

    return {
        "ei_class": "ELF32" if ei_class == 1 else ("ELF64" if ei_class == 2 else ei_class),
        "ei_data": "little" if ei_data == 1 else ("big" if ei_data == 2 else ei_data),
        "e_type": e_type,
        "e_machine": e_machine,
    }


def _inspect_mcumgr_zip(data: bytes) -> dict[str, object]:
    manifest_summary: dict[str, object] | None = None

    try:
        _validate_zip_directory_bounds(data, max_entries=_MAX_ZIP_ENTRIES)

        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infolist = zf.infolist()
            if len(infolist) > _MAX_ZIP_ENTRIES:
                raise ValueError(f"MCUmgr ZIP exceeds {_MAX_ZIP_ENTRIES} entry limit ({len(infolist)} entries)")

            members = [{"name": info.filename, "size": info.file_size} for info in infolist]
            manifest_info = next((info for info in infolist if info.filename == "manifest.json"), None)
            if manifest_info is not None:
                if manifest_info.file_size > _MAX_ZIP_MANIFEST_BYTES:
                    raise ValueError(f"manifest.json exceeds {_MAX_ZIP_MANIFEST_BYTES} byte limit")

                with zf.open(manifest_info) as mf:
                    raw_bytes = mf.read(_MAX_ZIP_MANIFEST_BYTES + 1)
                if len(raw_bytes) > _MAX_ZIP_MANIFEST_BYTES:
                    raise ValueError(f"manifest.json exceeds {_MAX_ZIP_MANIFEST_BYTES} byte limit")

                raw_manifest = _loads_json_bounded(raw_bytes.decode("utf-8"))
                if isinstance(raw_manifest, dict):
                    raw_files = raw_manifest.get("files")
                    if isinstance(raw_files, list) and len(raw_files) > _MAX_ZIP_ENTRIES:
                        raise ValueError(f"MCUmgr manifest exceeds {_MAX_ZIP_ENTRIES} file entry limit")

                    manifest_summary = {
                        str(k): v for k, v in raw_manifest.items() if k in ("format-version", "time", "files")
                    }
    except (
        zipfile.BadZipFile,
        UnicodeDecodeError,
        RuntimeError,
        NotImplementedError,
        EOFError,
        RecursionError,
        zlib.error,
        lzma.LZMAError,
    ) as err:
        raise ValueError(f"malformed MCUmgr ZIP: {err}") from err

    return {
        "member_count": len(members),
        "members": members,
        "manifest": manifest_summary,
    }


def _read_word_from_segments(segments: tuple[tuple[int, bytes], ...], addr: int) -> bytes | None:
    for start, buf in segments:
        if start <= addr and addr + 4 <= start + len(buf):
            off = addr - start
            return buf[off : off + 4]

    return None


def _validate_ti_f2(data: bytes, chip: TiChipSpec, *, allow_raw: bool = False) -> dict[str, object]:
    fmt = detect_format(data)
    errors: list[str] = []
    out_of_bounds: list[dict[str, object]] = []
    segments: tuple[tuple[int, bytes], ...] = ()

    if fmt is FirmwareFormat.IHEX:
        try:
            parsed = _parse_ihex_stdlib(data)
            segments = parsed.segments
            if not parsed.has_eof:
                errors.append(f"{chip.name}: Intel HEX image is missing EOF record (:00000001FF)")
        except ValueError as err:
            errors.append(str(err))
    elif fmt is FirmwareFormat.RAW_BIN:
        if allow_raw:
            segments = ((0, data),) if data else ()
        elif data.lstrip(b" \t\r\n").startswith(b":"):
            errors.append(
                f"{chip.name}: input starts with ':' but failed Intel HEX framing/checksum "
                "(malformed Intel HEX); pass allow_raw=true only for intentional raw binaries"
            )
        else:
            errors.append(
                f"{chip.name}: unrecognized raw binary (RAW_BIN); pass allow_raw=true to explicitly "
                "validate a raw binary at base 0x00000000"
            )
    else:
        errors.append(f"{chip.name}: expected IHEX or RAW_BIN image, got {fmt.value}")

    if not segments and not errors:
        errors.append(f"{chip.name}: image contains no programmable segments")

    ccfg_page_start = chip.ccfg_base if chip.m33 else chip.flash_size - chip.page_size
    ccfg_page_end = chip.ccfg_base + chip.ccfg_size if chip.m33 else chip.flash_size
    ccfg_overlap = False

    for start, buf in segments:
        end = start + len(buf)
        if not contains_range(chip, start, len(buf)):
            out_of_bounds.append({"start": f"0x{start:08X}", "end": f"0x{end:08X}", "size": len(buf)})
        if start < ccfg_page_end and end > ccfg_page_start:
            ccfg_overlap = True

    ccfg_validated = False
    if ccfg_overlap and not out_of_bounds:
        bl_cfg = _read_word_from_segments(segments, chip.bl_config_addr)
        erase_cfg = _read_word_from_segments(segments, chip.erase_conf_addr)
        iv_cfg = _read_word_from_segments(segments, chip.image_valid_conf_addr)
        ec1_addr = chip.erase_conf_1_addr
        ec1_cfg = _read_word_from_segments(segments, ec1_addr) if ec1_addr is not None else None
        wp_raw = [_read_word_from_segments(segments, addr) for addr in chip.write_protect_addrs]

        missing: list[str] = []
        if bl_cfg is None:
            missing.append(f"BL_CONFIG@0x{chip.bl_config_addr:08X}")
        if erase_cfg is None:
            missing.append(f"ERASE_CONF@0x{chip.erase_conf_addr:08X}")
        if ec1_addr is not None and ec1_cfg is None:
            missing.append(f"ERASE_CONF_1@0x{ec1_addr:08X}")
        if iv_cfg is None:
            missing.append(f"IMAGE_VALID_CONF@0x{chip.image_valid_conf_addr:08X}")
        if any(w is None for w in wp_raw):
            missing.append("WRITE_PROTECT")

        if missing:
            errors.append(
                f"{chip.name}: image overlaps CCFG region (0x{ccfg_page_start:08X}..0x{ccfg_page_end:08X}) "
                f"without complete CCFG fields: {', '.join(missing)}"
            )
        elif bl_cfg is not None and erase_cfg is not None and iv_cfg is not None:
            wp_words = [w for w in wp_raw if w is not None]
            try:
                validate_ccfg(
                    chip,
                    bl_config=bl_cfg,
                    erase_conf=erase_cfg,
                    image_valid_conf=iv_cfg,
                    write_protect_words=wp_words,
                    erase_conf_1=ec1_cfg,
                )
                ccfg_validated = True
            except CcfgValidationError as err:
                errors.append(str(err))

    unchecked: list[str] = ["image_integrity_digest", "image_authenticity"]
    if fmt is FirmwareFormat.RAW_BIN and allow_raw:
        unchecked.append("raw_binary_base_address_assumed_0x0")

    return {
        "profile": chip.name,
        "family": "sbl_f2",
        "detected_format": fmt.value,
        "segment_count": len(segments),
        "ccfg_overlap": ccfg_overlap,
        "ccfg_validated": ccfg_validated,
        "out_of_bounds": out_of_bounds,
        "structural_ok": not out_of_bounds and not errors,
        "integrity_verified": False,
        "authenticity_verified": False,
        "unchecked": unchecked,
        "errors": errors,
    }


def _validate_efr32(data: bytes, profile_name: str) -> dict[str, object]:
    chip = EFR32_CHIPS[profile_name]
    errors: list[str] = []
    program_windows: list[dict[str, object]] = []
    integrity_verified = False
    unchecked: list[str] = ["image_authenticity"]

    try:
        report = validate_gbl3_for_chip(data, chip)
        program_windows = [{"address": f"0x{addr:08X}", "size": sz} for addr, sz in report.windows]
        integrity_verified = report.crc32_verified
        unchecked = list(report.unchecked)
    except Efr32SpecError as err:
        errors.append(str(err))

    return {
        "profile": chip.name,
        "family": "efr32",
        "detected_format": detect_format(data).value,
        "app_window": {"start": f"0x{chip.app_start:08X}", "end": f"0x{chip.app_end:08X}"},
        "program_windows": program_windows,
        "structural_ok": not errors,
        "integrity_verified": integrity_verified,
        "authenticity_verified": False,
        "unchecked": unchecked,
        "errors": errors,
    }


def _validate_esp(data: bytes, spec: _EspProfileSpec) -> dict[str, object]:
    fmt = detect_format(data)
    errors: list[str] = []
    unchecked: list[str] = ["esp_image_checksum_and_sha256", "secure_boot_signature"]

    if fmt is FirmwareFormat.ESP_FULL:
        boot_offset = _find_esp_boot_offset(data)
        if boot_offset is None:
            errors.append(f"{spec.name}: cannot locate bootloader header in full image")
        else:
            if boot_offset != spec.bootloader_offset:
                errors.append(f"{spec.name}: bootloader at 0x{boot_offset:X}, expected 0x{spec.bootloader_offset:X}")

            (chip_id,) = _U16_LE.unpack_from(data, boot_offset + 12)
            if chip_id != spec.chip_id:
                errors.append(f"{spec.name}: bootloader chip_id {chip_id}, expected {spec.chip_id}")

            if len(data) < PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE:
                errors.append(f"{spec.name}: full image ends before partition table")
            else:
                try:
                    table = parse_partition_table(
                        data[PARTITION_TABLE_OFFSET : PARTITION_TABLE_OFFSET + PARTITION_TABLE_SIZE]
                    )
                    if not table.md5_verified:
                        unchecked.append("partition_table_md5")

                    first_app = table.ota_slots[0] if table.ota_slots else table.factory
                    if first_app is not None:
                        slot_off = first_app.offset
                        if slot_off + 24 > len(data):
                            errors.append(
                                f"{spec.name}: full image truncated before app slot '{first_app.label}' "
                                f"header at 0x{slot_off:X}"
                            )
                        elif data[slot_off] != ESP_IMAGE_MAGIC:
                            errors.append(
                                f"{spec.name}: app slot '{first_app.label}' missing ESP image magic "
                                f"at 0x{slot_off:X} (got 0x{data[slot_off]:02X})"
                            )
                        else:
                            (slot_chip_id,) = _U16_LE.unpack_from(data, slot_off + 12)
                            if slot_chip_id != spec.chip_id:
                                errors.append(f"{spec.name}: app slot chip_id {slot_chip_id}, expected {spec.chip_id}")
                except EspSpecError as err:
                    errors.append(str(err))
    elif fmt is FirmwareFormat.ESP_APP:
        (chip_id,) = _U16_LE.unpack_from(data, 12)
        if chip_id != spec.chip_id:
            errors.append(f"{spec.name}: app header chip_id {chip_id}, expected {spec.chip_id}")

        try:
            parse_app_description(data)
        except AppDescSpecError as err:
            errors.append(str(err))
    else:
        errors.append(f"{spec.name}: expected ESP_APP or ESP_FULL image, got {fmt.value}")

    return {
        "profile": spec.name,
        "family": "esp",
        "detected_format": fmt.value,
        "structural_ok": not errors,
        "integrity_verified": False,
        "authenticity_verified": False,
        "unchecked": unchecked,
        "errors": errors,
    }


def _validate_mcuboot(data: bytes) -> dict[str, object]:
    errors: list[str] = []
    img: McubootImage | None = None

    try:
        img = parse_mcuboot_image(data, verify_sha256=True)
    except McubootError as err:
        errors.append(str(err))

    structural_ok = not errors
    integrity_verified = bool(structural_ok and img is not None and img.sha256_verified)
    unchecked: list[str] = []
    if not integrity_verified:
        unchecked.append("sha256_tlv" if img is None or img.sha256 is None else "sha256_digest")
    unchecked.append("image_signature")

    return {
        "profile": "MCUBOOT",
        "family": "mcuboot",
        "detected_format": detect_format(data).value,
        "structural_ok": structural_ok,
        "integrity_verified": integrity_verified,
        "authenticity_verified": False,
        "unchecked": unchecked,
        "errors": errors,
    }


def _supported_profiles_text() -> str:
    names = [
        *TI_CHIPS_BY_NAME.keys(),
        *EFR32_CHIPS.keys(),
        *_ESP_PROFILES.keys(),
        "MCUBOOT",
    ]
    return ", ".join(names)


def _validate_arg_keys(
    args: dict[str, object],
    *,
    required: frozenset[str],
    allowed: frozenset[str],
) -> None:
    unknown = set(args) - allowed
    if unknown:
        raise _JsonRpcError(-32602, f"Unexpected argument(s): {', '.join(sorted(unknown))}")

    missing = required - set(args)
    if missing:
        raise _JsonRpcError(-32602, f"Missing required argument(s): {', '.join(sorted(missing))}")


def _call_detect_format(args: dict[str, object], allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    _validate_arg_keys(args, required=frozenset({"path"}), allowed=frozenset({"path"}))
    path, data = _read_confined_file(args["path"], allowed_roots)
    fmt = detect_format(data)
    magic_hex = None if fmt is FirmwareFormat.RAW_BIN else data[:16].hex()

    return {
        "path": path,
        "format": fmt.name,
        "format_value": fmt.value,
        "size_bytes": len(data),
        "magic_hex": magic_hex,
    }


def _call_inspect_image(args: dict[str, object], allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    _validate_arg_keys(args, required=frozenset({"path"}), allowed=frozenset({"path"}))
    path, data = _read_confined_file(args["path"], allowed_roots)
    fmt = detect_format(data)

    summary: dict[str, object]
    if fmt is FirmwareFormat.MCUBOOT:
        summary = _inspect_mcuboot(data)
    elif fmt is FirmwareFormat.ESP_APP:
        summary = _inspect_esp_app_payload(data)
    elif fmt is FirmwareFormat.ESP_FULL:
        summary = _inspect_esp_full(data)
    elif fmt is FirmwareFormat.GBL3:
        summary = _inspect_gbl3(data)
    elif fmt is FirmwareFormat.IHEX:
        summary = _inspect_ihex(data)
    elif fmt is FirmwareFormat.ELF:
        summary = _inspect_elf(data)
    elif fmt is FirmwareFormat.MCUMGR_ZIP:
        summary = _inspect_mcumgr_zip(data)
    else:
        summary = {"recognized": False}

    return {
        "path": path,
        "format": fmt.value,
        "size_bytes": len(data),
        **summary,
    }


def _call_validate_memory_map(args: dict[str, object], allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    _validate_arg_keys(
        args, required=frozenset({"path", "profile"}), allowed=frozenset({"path", "profile", "allow_raw"})
    )
    path_obj = args["path"]
    profile_obj = args["profile"]
    allow_raw_obj = args.get("allow_raw", False)
    if not isinstance(profile_obj, str) or not profile_obj.strip():
        raise ValueError("profile must be a non-empty string")
    if not isinstance(allow_raw_obj, bool):
        raise ValueError("allow_raw must be a boolean")

    path, data = _read_confined_file(path_obj, allowed_roots)
    norm = profile_obj.strip().upper()

    result: dict[str, object]
    if norm in _TI_PROFILES_UPPER:
        result = _validate_ti_f2(data, TI_CHIPS_BY_NAME[_TI_PROFILES_UPPER[norm]], allow_raw=allow_raw_obj)
    elif allow_raw_obj:
        raise ValueError("allow_raw is only supported for TI F2 profiles")
    elif norm in _EFR32_PROFILES_UPPER:
        result = _validate_efr32(data, _EFR32_PROFILES_UPPER[norm])
    elif norm in _ESP_PROFILES:
        result = _validate_esp(data, _ESP_PROFILES[norm])
    elif norm == "MCUBOOT":
        result = _validate_mcuboot(data)
    else:
        raise ValueError(f"Unknown silicon profile {profile_obj!r}; supported: {_supported_profiles_text()}")

    return {"path": path, "size_bytes": len(data), **result}


def _call_sbl_frame_encode(args: dict[str, object], _allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    _validate_arg_keys(args, required=frozenset({"cmd"}), allowed=frozenset({"cmd", "payload_hex"}))
    cmd_obj = args["cmd"]
    payload_obj = args.get("payload_hex", "")
    if isinstance(cmd_obj, bool) or not isinstance(cmd_obj, int):
        raise ValueError("cmd must be an integer")
    if not isinstance(payload_obj, str):
        raise ValueError("payload_hex must be a hex string")

    payload = bytes.fromhex(payload_obj)
    frame = encode_packet(cmd_obj, payload)

    return {
        "cmd": cmd_obj,
        "cmd_hex": f"0x{cmd_obj:02X}",
        "payload_len": len(payload),
        "frame_len": len(frame),
        "checksum": frame[1],
        "frame_hex": frame.hex(),
    }


def _call_sbl_frame_decode(args: dict[str, object], _allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    _validate_arg_keys(args, required=frozenset({"frame_hex"}), allowed=frozenset({"frame_hex"}))
    frame_obj = args["frame_hex"]
    if not isinstance(frame_obj, str):
        raise ValueError("frame_hex must be a hex string")

    raw = bytes.fromhex(frame_obj)
    payload, consumed = decode_packet(raw)
    opcode = payload[0]
    data = payload[1:]

    try:
        f2_command: str | None = SblCommand(opcode).name
    except ValueError:
        f2_command = None

    return {
        "opcode": opcode,
        "opcode_hex": f"0x{opcode:02X}",
        "f2_command": f2_command,
        "data_len": len(data),
        "data_hex": data.hex(),
        "consumed_bytes": consumed,
    }


_ToolHandler = Callable[[dict[str, object], tuple[Path, ...]], dict[str, object]]

_TOOL_HANDLERS: Final[dict[str, _ToolHandler]] = {
    "detect_format": _call_detect_format,
    "inspect_image": _call_inspect_image,
    "validate_memory_map": _call_validate_memory_map,
    "sbl_frame_encode": _call_sbl_frame_encode,
    "sbl_frame_decode": _call_sbl_frame_decode,
}

_TOOL_SCHEMAS: Final[tuple[dict[str, object], ...]] = (
    {
        "name": "detect_format",
        "description": "Detect firmware container or binary image format from leading headers (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to firmware file on disk."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "inspect_image",
        "description": "Extract structured metadata from MCUboot, ESP, GBL3, Intel HEX, ELF, or MCUmgr ZIP images.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to firmware file on disk."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "validate_memory_map",
        "description": "Validate firmware address extents, CCFG/app windows, or headers against a public profile.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to firmware file on disk."},
                "profile": {"type": "string", "description": "Public silicon or container profile name."},
                "allow_raw": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Explicitly allow validating raw binary (RAW_BIN) files at base 0x00000000 for TI F2 profiles."
                    ),
                },
            },
            "required": ["path", "profile"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sbl_frame_encode",
        "description": "Encode an opcode-agnostic SBL command frame [size, checksum, opcode, *payload].",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {"type": "integer", "description": "8-bit command opcode (0..255)."},
                "payload_hex": {
                    "type": "string",
                    "default": "",
                    "description": "Optional hex-encoded payload bytes (max 252 bytes).",
                },
            },
            "required": ["cmd"],
            "additionalProperties": False,
        },
    },
    {
        "name": "sbl_frame_decode",
        "description": "Decode and checksum-verify an SBL wire frame hex string (skipping leading 0x00 bytes).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "frame_hex": {"type": "string", "description": "Hex-encoded SBL frame bytes."},
            },
            "required": ["frame_hex"],
            "additionalProperties": False,
        },
    },
)


def _ok_response(req_id: str | int | float | None, result: dict[str, object]) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error_response(req_id: str | int | float | None, code: int, message: str) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _summarize_tool_result(tool_name: str, result: dict[str, object]) -> str:
    if tool_name == "detect_format":
        return f"{result['path']}: {result['format']} ({result['size_bytes']} bytes)"
    if tool_name == "inspect_image":
        return f"{result['path']}: inspected {result['format']} ({result['size_bytes']} bytes)"
    if tool_name == "validate_memory_map":
        return (
            f"{result['profile']}: structural_ok={result['structural_ok']}, "
            f"integrity_verified={result['integrity_verified']}, "
            f"authenticity_verified={result['authenticity_verified']}"
        )
    if tool_name == "sbl_frame_encode":
        return f"Encoded SBL frame {result['cmd_hex']} ({result['frame_len']} bytes)"
    if tool_name == "sbl_frame_decode":
        return f"Decoded SBL frame {result['opcode_hex']} ({result['data_len']} payload bytes)"
    return f"{tool_name}: ok"


def _resolve_effective_roots(allowed_roots: Sequence[str | Path] | None) -> tuple[Path, ...]:
    if allowed_roots is None:
        return resolve_allowed_roots((), include_env=True)
    return resolve_allowed_roots(allowed_roots, include_env=False)


def _handle_tools_call(params: dict[str, object], allowed_roots: tuple[Path, ...]) -> dict[str, object]:
    raw_name = params.get("name")
    if not isinstance(raw_name, str) or not raw_name:
        raise _JsonRpcError(-32602, "Invalid params: 'name' must be a non-empty string")

    raw_args = params.get("arguments")
    if raw_args is None:
        args: dict[str, object] = {}
    elif isinstance(raw_args, dict):
        args = {}
        for k, v in raw_args.items():
            if not isinstance(k, str):
                raise _JsonRpcError(-32602, "Invalid params: 'arguments' keys must be strings")
            args[k] = v
    else:
        raise _JsonRpcError(-32602, "Invalid params: 'arguments' must be an object")

    handler = _TOOL_HANDLERS.get(raw_name)
    if handler is None:
        raise _JsonRpcError(-32602, f"Unknown tool: {raw_name}")

    try:
        result = handler(args, allowed_roots)
    except (
        OSError,
        ValueError,
        zipfile.BadZipFile,
        RuntimeError,
        NotImplementedError,
        EOFError,
        RecursionError,
        zlib.error,
        lzma.LZMAError,
    ) as err:
        return {
            "content": [{"type": "text", "text": str(err)}],
            "isError": True,
        }

    return {
        "content": [{"type": "text", "text": _summarize_tool_result(raw_name, result)}],
        "structuredContent": result,
        "isError": False,
    }


def dispatch(
    msg: dict[str, object],
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> dict[str, object] | None:
    """Dispatch one parsed JSON-RPC 2.0 MCP message object."""
    has_id = "id" in msg
    raw_id = msg.get("id")
    if has_id and (isinstance(raw_id, bool) or (raw_id is not None and not isinstance(raw_id, (str, int, float)))):
        return _error_response(None, -32600, "Invalid Request: invalid id")
    req_id: str | int | float | None = raw_id if isinstance(raw_id, (str, int, float)) else None

    if "jsonrpc" in msg and msg["jsonrpc"] != "2.0":
        return _error_response(req_id if has_id else None, -32600, "Invalid Request: unsupported jsonrpc version")

    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _error_response(req_id if has_id else None, -32600, "Invalid Request: missing method")

    if method == "notifications/initialized" or (not has_id and method.startswith("notifications/")):
        return None
    if not has_id:
        return None

    params: dict[str, object] = {}
    if "params" in msg and msg["params"] is not None:
        raw_params = msg["params"]
        if not isinstance(raw_params, dict):
            return _error_response(req_id, -32602, "Invalid params: expected object")
        for k, v in raw_params.items():
            if not isinstance(k, str):
                return _error_response(req_id, -32602, "Invalid params: keys must be strings")
            params[k] = v

    if method == "initialize":
        raw_ver = params.get("protocolVersion")
        if raw_ver is None:
            version = DEFAULT_PROTOCOL_VERSION
        elif not isinstance(raw_ver, str) or not raw_ver.strip():
            return _error_response(req_id, -32602, "Invalid params: 'protocolVersion' must be a non-empty string")
        elif raw_ver in SUPPORTED_PROTOCOL_VERSIONS:
            version = raw_ver
        else:
            version = DEFAULT_PROTOCOL_VERSION

        return _ok_response(
            req_id,
            {
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "wirespec-mcp", "version": __version__},
            },
        )

    if method == "ping":
        return _ok_response(req_id, {})

    if method == "tools/list":
        return _ok_response(req_id, {"tools": list(_TOOL_SCHEMAS)})

    if method == "tools/call":
        try:
            effective_roots = _resolve_effective_roots(allowed_roots)
            return _ok_response(req_id, _handle_tools_call(params, effective_roots))
        except _JsonRpcError as err:
            return _error_response(req_id, err.code, err.message)

    return _error_response(req_id, -32601, f"Method not found: {method}")


def handle_line(
    line: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> dict[str, object] | None:
    """Parse one newline-delimited JSON-RPC 2.0 line and dispatch it."""
    if len(line.encode("utf-8", errors="replace")) > _MAX_LINE_BYTES:
        return _error_response(None, -32600, f"Invalid Request: line exceeds {_MAX_LINE_BYTES} byte limit")
    if not line.strip():
        return None

    try:
        raw: object = _loads_json_bounded(line)
    except json.JSONDecodeError as err:
        return _error_response(None, -32700, f"Parse error: {err.msg}")
    except (ValueError, RecursionError) as err:
        return _error_response(None, -32600, f"Invalid Request: {err}")

    if not isinstance(raw, dict):
        return _error_response(None, -32600, "Invalid Request: expected JSON object")

    msg: dict[str, object] = {}
    for k, v in raw.items():
        if not isinstance(k, str):
            return _error_response(None, -32600, "Invalid Request: object keys must be strings")
        msg[k] = v

    return dispatch(msg, allowed_roots=allowed_roots)


def serve(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> None:
    """Run the line-delimited stdio MCP server loop until EOF."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    effective_roots = _resolve_effective_roots(allowed_roots)

    while True:
        line = in_stream.readline(_MAX_LINE_BYTES + 1)
        if not line:
            break

        if len(line) > _MAX_LINE_BYTES and not line.endswith("\n"):
            while True:
                chunk = in_stream.readline(_MAX_LINE_BYTES + 1)
                if not chunk or chunk.endswith("\n"):
                    break

            response: dict[str, object] | None = _error_response(
                None,
                -32600,
                f"Invalid Request: line exceeds {_MAX_LINE_BYTES} byte limit",
            )
        else:
            response = handle_line(line, allowed_roots=effective_roots)

        if response is not None:
            out_stream.write(json.dumps(response) + "\n")
            out_stream.flush()


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wirespec-mcp",
        description="Read-only stdio MCP server exposing wirespec firmware parsers and validators.",
    )

    parser.add_argument(
        "--allow-root",
        dest="allow_roots",
        action="append",
        default=[],
        metavar="DIR",
        help=(
            "Directory root eligible for read-only file inspection "
            f"(repeatable; can also be supplied via {ENV_ALLOWED_ROOTS})."
        ),
    )

    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """CLI entry point for wirespec-mcp."""
    args = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    roots = resolve_allowed_roots(args.allow_roots, include_env=True)
    serve(allowed_roots=roots)


if __name__ == "__main__":
    main()
