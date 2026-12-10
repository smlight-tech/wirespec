# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""MCUboot binary image header and TLV parser/validator.

Derived from public MCUboot design and image header specifications
(`docs/design.md` and `boot/bootutil/include/bootutil/image.h`).
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum
from typing import Final

__all__ = [
    "MCUBOOT_HEADER_SIZE",
    "MCUBOOT_MAGIC",
    "TLV_INFO_MAGIC",
    "TLV_PROT_INFO_MAGIC",
    "McubootError",
    "McubootHeader",
    "McubootImage",
    "McubootTlv",
    "McubootTlvMagic",
    "McubootTlvType",
    "McubootVersion",
    "parse_mcuboot_header",
    "parse_mcuboot_image",
]

MCUBOOT_MAGIC: Final = 0x96F3B83D
MCUBOOT_HEADER_SIZE: Final = 32
_HEADER_STRUCT: Final = struct.Struct("<IIHHIIBBHI4s")


class McubootTlvMagic(IntEnum):
    """MCUboot TLV area magic identifiers."""

    INFO = 0x6907
    PROT_INFO = 0x6908


TLV_INFO_MAGIC: Final = McubootTlvMagic.INFO
TLV_PROT_INFO_MAGIC: Final = McubootTlvMagic.PROT_INFO
_TLV_INFO_STRUCT: Final = struct.Struct("<HH")
_TLV_ENTRY_STRUCT: Final = struct.Struct("<HH")


class McubootTlvType(IntEnum):
    """MCUboot image TLV type identifiers."""

    KEYHASH = 0x01
    PUBKEY = 0x02

    SHA256 = 0x10
    SHA384 = 0x11
    SHA512 = 0x12

    RSA2048_PSS = 0x20
    ECDSA224 = 0x21
    ECDSA_SIG = 0x22
    RSA3072_PSS = 0x23
    ED25519 = 0x24

    ENC_RSA2048 = 0x30
    ENC_KW = 0x31
    ENC_EC256 = 0x32
    ENC_X25519 = 0x33

    DEPENDENCY = 0x40
    SEC_CNT = 0x50
    BOOT_RECORD = 0x60


class McubootError(ValueError):
    """Invalid or malformed MCUboot image header or TLV block."""


@dataclass(frozen=True)
class McubootVersion:
    """MCUboot semantic image version (`struct image_version`)."""

    major: int
    minor: int
    revision: int
    build_num: int


@dataclass(frozen=True)
class McubootHeader:
    """Decoded 32-byte MCUboot image header (`struct image_header`)."""

    magic: int
    load_addr: int
    hdr_size: int
    protect_tlv_size: int
    img_size: int
    flags: int
    version: McubootVersion


@dataclass(frozen=True)
class McubootTlv:
    """Single TLV entry from a protected or unprotected MCUboot TLV area."""

    tlv_type: int
    value: bytes
    protected: bool


@dataclass(frozen=True)
class McubootImage:
    """Parsed MCUboot image with header, protected/unprotected TLVs, and digest."""

    header: McubootHeader
    protected_tlvs: tuple[McubootTlv, ...]
    tlvs: tuple[McubootTlv, ...]
    sha256: bytes | None
    sha256_verified: bool = False


def _as_bytes_view(data: Buffer) -> memoryview:
    return memoryview(data).cast("B")


def _parse_tlv_entries(
    mv: memoryview,
    start: int,
    end: int,
    *,
    protected: bool,
) -> tuple[McubootTlv, ...]:
    entries: list[McubootTlv] = []
    pos = start

    while pos < end:
        if pos + _TLV_ENTRY_STRUCT.size > end:
            raise McubootError(f"truncated MCUboot TLV entry header at offset 0x{pos:X}")

        tlv_type, tlv_len = _TLV_ENTRY_STRUCT.unpack_from(mv, pos)
        val_start = pos + _TLV_ENTRY_STRUCT.size
        val_end = val_start + tlv_len
        if val_end > end:
            raise McubootError(
                f"truncated MCUboot TLV 0x{tlv_type:04X} at offset 0x{pos:X}: "
                f"needs {tlv_len} bytes, only {end - val_start} available"
            )

        entries.append(McubootTlv(tlv_type=tlv_type, value=bytes(mv[val_start:val_end]), protected=protected))
        pos = val_end

    return tuple(entries)


def parse_mcuboot_header(data: Buffer) -> McubootHeader:
    """Parse and validate the leading 32-byte MCUboot image header."""
    mv = _as_bytes_view(data)
    if len(mv) < MCUBOOT_HEADER_SIZE:
        raise McubootError(f"MCUboot image too short for header: {len(mv)} bytes (need >= {MCUBOOT_HEADER_SIZE})")

    magic, load_addr, hdr_size, protect_tlv_size, img_size, flags, major, minor, revision, build_num, _ = (
        _HEADER_STRUCT.unpack_from(mv, 0)
    )

    if magic != MCUBOOT_MAGIC:
        raise McubootError(f"invalid MCUboot magic 0x{magic:08X} (expected 0x{MCUBOOT_MAGIC:08X})")
    if hdr_size < MCUBOOT_HEADER_SIZE:
        raise McubootError(f"invalid MCUboot hdr_size {hdr_size} (must be >= {MCUBOOT_HEADER_SIZE})")

    return McubootHeader(
        magic=magic,
        load_addr=load_addr,
        hdr_size=hdr_size,
        protect_tlv_size=protect_tlv_size,
        img_size=img_size,
        flags=flags,
        version=McubootVersion(major=major, minor=minor, revision=revision, build_num=build_num),
    )


def parse_mcuboot_image(data: Buffer, *, verify_sha256: bool = True) -> McubootImage:
    """Parse an MCUboot image, its protected/unprotected TLVs, and optionally verify SHA-256."""
    mv = _as_bytes_view(data)
    header = parse_mcuboot_header(mv)

    pos = header.hdr_size + header.img_size
    if pos > len(mv):
        raise McubootError(f"MCUboot image truncated: header+payload requires {pos} bytes, got {len(mv)}")

    protected_tlvs: tuple[McubootTlv, ...] = ()
    if header.protect_tlv_size > 0:
        if header.protect_tlv_size < _TLV_INFO_STRUCT.size:
            raise McubootError(
                f"invalid MCUboot protect_tlv_size {header.protect_tlv_size} (must be >= {_TLV_INFO_STRUCT.size})"
            )
        if pos + header.protect_tlv_size > len(mv):
            raise McubootError(
                f"truncated MCUboot protected TLV block at offset 0x{pos:X}: "
                f"needs {header.protect_tlv_size} bytes, only {len(mv) - pos} available"
            )

        prot_magic, prot_tot = _TLV_INFO_STRUCT.unpack_from(mv, pos)
        if prot_magic != TLV_PROT_INFO_MAGIC:
            raise McubootError(
                f"invalid MCUboot protected TLV magic 0x{prot_magic:04X} (expected 0x{TLV_PROT_INFO_MAGIC:04X})"
            )
        if prot_tot != header.protect_tlv_size:
            raise McubootError(
                f"MCUboot protected TLV total size {prot_tot} != header.protect_tlv_size {header.protect_tlv_size}"
            )

        protected_tlvs = _parse_tlv_entries(mv, pos + _TLV_INFO_STRUCT.size, pos + prot_tot, protected=True)
        pos += prot_tot

    hash_end = pos

    tlvs: tuple[McubootTlv, ...] = ()
    if pos < len(mv):
        if len(mv) - pos < _TLV_INFO_STRUCT.size:
            raise McubootError(f"truncated MCUboot TLV info header at offset 0x{pos:X}")

        tlv_magic, tlv_tot = _TLV_INFO_STRUCT.unpack_from(mv, pos)
        if tlv_magic != TLV_INFO_MAGIC:
            raise McubootError(f"invalid MCUboot TLV magic 0x{tlv_magic:04X} (expected 0x{TLV_INFO_MAGIC:04X})")
        if tlv_tot < _TLV_INFO_STRUCT.size or pos + tlv_tot > len(mv):
            raise McubootError(
                f"invalid MCUboot TLV block length {tlv_tot} at offset 0x{pos:X} ({len(mv) - pos} bytes remaining)"
            )

        tlvs = _parse_tlv_entries(mv, pos + _TLV_INFO_STRUCT.size, pos + tlv_tot, protected=False)

    if any(entry.tlv_type == McubootTlvType.SHA256 for entry in protected_tlvs):
        raise McubootError("SHA256 TLV is forbidden inside protected TLV block")

    sha_entries = [entry for entry in tlvs if entry.tlv_type == McubootTlvType.SHA256]
    if len(sha_entries) > 1:
        raise McubootError(f"expected at most one SHA256 TLV, found {len(sha_entries)}")

    sha256: bytes | None = None
    sha256_verified = False
    if sha_entries:
        digest = sha_entries[0].value
        if len(digest) != 32:
            raise McubootError(f"MCUboot SHA256 TLV must be 32 bytes, got {len(digest)}")

        if verify_sha256:
            expected = hashlib.sha256(mv[:hash_end]).digest()
            if expected != digest:
                raise McubootError("MCUboot SHA-256 verification failed")
            sha256_verified = True

        sha256 = digest

    return McubootImage(
        header=header,
        protected_tlvs=protected_tlvs,
        tlvs=tlvs,
        sha256=sha256,
        sha256_verified=sha256_verified,
    )
