# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.efr32 (Series 2 flash maps and GBLv3 validators)."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

import pytest

from wirespec import efr32


def _make_gbl3(tags: list[tuple[int, bytes]], *, crc_override: int | None = None) -> bytes:
    out = bytearray()
    for tag_id, payload in tags:
        out.extend(struct.pack("<II", tag_id, len(payload)))
        out.extend(payload)
    out.extend(struct.pack("<II", efr32.Gbl3TagId.END, 4))
    crc = crc_override if crc_override is not None else (zlib.crc32(out) & 0xFFFFFFFF)
    out.extend(struct.pack("<I", crc))
    return bytes(out)


@dataclass(frozen=True)
class _FakePygblTag:
    tag_id: int
    address: int
    data: bytes


@dataclass(frozen=True)
class _FakePygblMarker:
    tag_id: int


def test_efr32_chip_specs_and_aliases() -> None:
    assert efr32.EFR32MG21 is efr32.EFR32MG21_768K
    assert efr32.EFR32MG24 is efr32.EFR32MG24_1024K
    assert efr32.EFR32MG26 is efr32.EFR32MG26_3200K

    assert efr32.EFR32MG21_768K.flash_base == 0x00000000
    assert efr32.EFR32MG21_768K.app_start == 0x00004000
    assert efr32.EFR32MG21_768K.app_end == 768 * 1024

    assert efr32.EFR32MG24_1536K.flash_base == 0x08000000
    assert efr32.EFR32MG24_1536K.app_start == 0x08006000
    assert efr32.EFR32MG24_1536K.app_end == 0x08000000 + 1536 * 1024
    assert efr32.EFR32MG26_3200K.userdata_base == 0x0FE00000
    assert efr32.EFR32MG26_3200K.devinfo_base == 0x0FE08000

    assert efr32.efr32_chip_by_name("EFR32MG24_1536K") is efr32.EFR32MG24_1536K
    assert efr32.EFR32_CHIPS["EFR32MG26"] is efr32.EFR32MG26_3200K
    with pytest.raises(efr32.Efr32SpecError):
        efr32.efr32_chip_by_name("EFR32MG99")


def test_parse_gbl3_tags_and_errors() -> None:
    header_payload = struct.pack("<II", 0x03000000, 0)
    prog_payload = struct.pack("<I", efr32.EFR32MG24.app_start) + b"\xaa" * 64
    raw = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, header_payload),
            (efr32.Gbl3TagId.APP_INFO, b"\x00" * 16),
            (efr32.Gbl3TagId.PROG, prog_payload),
        ]
    )

    tags = efr32.parse_gbl3_tags(raw)
    assert [t.tag_id for t in tags] == [
        efr32.Gbl3TagId.HEADER,
        efr32.Gbl3TagId.APP_INFO,
        efr32.Gbl3TagId.PROG,
        efr32.Gbl3TagId.END,
    ]
    assert tags[2].payload == prog_payload

    # Bad CRC
    bad_crc = _make_gbl3([(efr32.Gbl3TagId.HEADER, header_payload)], crc_override=0x12345678)
    with pytest.raises(efr32.GblValidationError, match="CRC-32"):
        efr32.parse_gbl3_tags(bad_crc)

    # First tag not HEADER
    wrong_first = _make_gbl3([(efr32.Gbl3TagId.PROG, prog_payload)])
    with pytest.raises(efr32.GblValidationError, match="HEADER"):
        efr32.parse_gbl3_tags(wrong_first)

    # Trailing bytes after END
    with pytest.raises(efr32.GblValidationError, match="trailing"):
        efr32.parse_gbl3_tags(raw + b"\x00")

    # Truncated payload / missing END
    with pytest.raises(efr32.GblValidationError):
        efr32.parse_gbl3_tags(raw[:-2])
    no_end = struct.pack("<II", efr32.Gbl3TagId.HEADER, 8) + header_payload
    with pytest.raises(efr32.GblValidationError, match="END"):
        efr32.parse_gbl3_tags(no_end)


def test_validate_gbl3_for_chip_bytes_and_pygbl_duck_types() -> None:
    hdr = struct.pack("<II", 0x03000000, 0)
    mg24 = efr32.EFR32MG24_1024K
    mg21 = efr32.EFR32MG21_768K

    raw_mg24 = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.ERASEPROG, struct.pack("<I", mg24.app_start) + b"\x55" * 128),
        ]
    )
    mg24_report = efr32.validate_gbl3_for_chip(raw_mg24, mg24)
    assert mg24_report.windows == ((mg24.app_start, 128),)
    assert mg24_report.structural_ok is True
    assert mg24_report.integrity_verified is True
    assert mg24_report.authenticity_verified is False
    assert mg24_report.unchecked == ("image_authenticity",)

    # Wrong chip memory map
    with pytest.raises(efr32.GblValidationError, match="outside app region"):
        efr32.validate_gbl3_for_chip(raw_mg24, mg21)

    # Overwriting bootloader region
    raw_overwrite_btl = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.flash_base) + b"\x11" * 64),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="outside app region"):
        efr32.validate_gbl3_for_chip(raw_overwrite_btl, mg24)

    # Overflowing flash end
    raw_overflow = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_end - 16) + b"\x11" * 32),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="outside app region"):
        efr32.validate_gbl3_for_chip(raw_overflow, mg24)

    # Compressed PROG_LZ4 / PROG_LZMA check base inside [app_start, app_end)
    raw_lz4 = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG_LZ4, struct.pack("<I", mg24.app_start) + b"lz4-stream"),
        ]
    )
    lz4_res = efr32.validate_gbl3_for_chip(raw_lz4, mg24)
    assert lz4_res.windows == ((mg24.app_start, 10),)
    assert "compressed_program_write_extents" in lz4_res.unchecked

    raw_lzma_oob = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG_LZMA, struct.pack("<I", mg24.app_end) + b"lzma"),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="outside app region"):
        efr32.validate_gbl3_for_chip(raw_lzma_oob, mg24)

    # Forbidden BOOTLOADER / SE_UPGRADE unless explicitly allowed
    raw_btl = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.BOOTLOADER, b"\x00" * 16),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\x00" * 16),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="BOOTLOADER"):
        efr32.validate_gbl3_for_chip(raw_btl, mg24)
    assert efr32.validate_gbl3_for_chip(raw_btl, mg24, allow_bootloader=True).windows == ((mg24.app_start, 16),)

    raw_se = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.SE_UPGRADE, b"\x00" * 16),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\x00" * 16),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="SE_UPGRADE"):
        efr32.validate_gbl3_for_chip(raw_se, mg24)

    # Encrypted GBLv3 image (UG489 §2.3): HEADER -> ENC_INIT -> ENC_GBL_DATA -> END + CRC-32
    raw_encrypted = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.ENC_INIT, b"\x01" * 16),
            (efr32.Gbl3TagId.ENC_GBL_DATA, b"\xaa" * 64),
        ]
    )
    enc_report = efr32.validate_gbl3_for_chip(raw_encrypted, mg24)
    assert enc_report.structural_ok is True
    assert enc_report.crc32_verified is True
    assert enc_report.windows == ()
    assert "encrypted_payload_decryption" in enc_report.unchecked

    # ENC_INIT without ENC_GBL_DATA or plaintext PROG still fails
    raw_enc_init_only = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.ENC_INIT, b"\x01" * 16),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="no program tags"):
        efr32.validate_gbl3_for_chip(raw_enc_init_only, mg24)
    assert efr32.validate_gbl3_for_chip(raw_se, mg24, allow_se_upgrade=True).windows == ((mg24.app_start, 16),)

    # No program tags
    raw_empty = _make_gbl3([(efr32.Gbl3TagId.HEADER, hdr)])
    with pytest.raises(efr32.GblValidationError, match="no program tags"):
        efr32.validate_gbl3_for_chip(raw_empty, mg24)

    # pygbl-compatible duck-typed tag objects alongside Gbl3Tag
    pygbl_tags: list[efr32.GblTagProtocol] = [
        _FakePygblMarker(efr32.Gbl3TagId.HEADER),
        _FakePygblTag(efr32.Gbl3TagId.PROG, mg24.app_start, b"\x01\x02\x03\x04"),
        _FakePygblTag(efr32.Gbl3TagId.PROG_LZ4, mg24.app_start + 0x1000, b"compressed"),
        _FakePygblMarker(efr32.Gbl3TagId.END),
    ]
    pygbl_report = efr32.validate_gbl3_for_chip(pygbl_tags, mg24)
    assert pygbl_report.windows == (
        (mg24.app_start, 4),
        (mg24.app_start + 0x1000, 10),
    )
    assert pygbl_report.crc32_verified is False
    assert "container_crc32" in pygbl_report.unchecked

    # Sequence of Gbl3Tag objects directly
    raw_tag_seq = [
        efr32.Gbl3Tag(efr32.Gbl3TagId.HEADER, hdr),
        efr32.Gbl3Tag(efr32.Gbl3TagId.PROG_LZMA, struct.pack("<I", mg24.app_start + 0x2000) + b"lzma-blob"),
    ]
    assert efr32.validate_gbl3_for_chip(raw_tag_seq, mg24).windows == ((mg24.app_start + 0x2000, 9),)


def test_gbl3_trailing_ff_padding_empty_prog_and_standalone_tags() -> None:
    hdr = struct.pack("<II", 0x03000000, 0)
    mg24 = efr32.EFR32MG24_1024K

    raw_app = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\xaa" * 32),
        ]
    )
    for pad_len in (1, 2, 3, 16):
        padded = raw_app + (b"\xff" * pad_len)
        tags = efr32.parse_gbl3_tags(padded)
        assert tags[-1].tag_id == efr32.Gbl3TagId.END
        assert efr32.validate_gbl3_for_chip(padded, mg24).windows == ((mg24.app_start, 32),)

    with pytest.raises(efr32.GblValidationError, match="trailing"):
        efr32.parse_gbl3_tags(raw_app + b"\xff\x00")

    empty_prog_at_end = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_end)),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="outside app region"):
        efr32.validate_gbl3_for_chip(empty_prog_at_end, mg24)

    standalone_btl = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.BOOTLOADER, b"\x00" * 16),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="BOOTLOADER"):
        efr32.validate_gbl3_for_chip(standalone_btl, mg24)
    assert efr32.validate_gbl3_for_chip(standalone_btl, mg24, allow_bootloader=True).windows == ()

    standalone_se = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.SE_UPGRADE, b"\x00" * 16),
        ]
    )
    with pytest.raises(efr32.GblValidationError, match="SE_UPGRADE"):
        efr32.validate_gbl3_for_chip(standalone_se, mg24)
    assert efr32.validate_gbl3_for_chip(standalone_se, mg24, allow_se_upgrade=True).windows == ()


def test_gbl3_tag_limit_enforcement() -> None:
    hdr = struct.pack("<II", 0x03000000, 0)
    mg24 = efr32.EFR32MG24_1024K

    tags_excess: list[tuple[int, bytes]] = [(efr32.Gbl3TagId.HEADER, hdr)]
    tags_excess.extend((efr32.Gbl3TagId.METADATA, b"") for _ in range(efr32.MAX_GBL3_TAGS))
    raw_excess = _make_gbl3(tags_excess)

    with pytest.raises(efr32.GblValidationError, match="tag limit"):
        efr32.parse_gbl3_tags(raw_excess)
    with pytest.raises(efr32.GblValidationError, match="tag limit"):
        efr32.validate_gbl3_for_chip(raw_excess, mg24)

    seq_excess = [efr32.Gbl3Tag(efr32.Gbl3TagId.METADATA, b"") for _ in range(efr32.MAX_GBL3_TAGS + 1)]
    with pytest.raises(efr32.GblValidationError, match="tag limit"):
        efr32.validate_gbl3_for_chip(seq_excess, mg24)


def test_inspect_gbl3_reports_integrity_and_unchecked_extents() -> None:
    hdr = struct.pack("<II", 0x03000000, 0)
    mg24 = efr32.EFR32MG24_1024K

    raw_plain = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\xaa" * 32),
        ]
    )
    plain_report = efr32.inspect_gbl3_for_chip(raw_plain, mg24)
    assert plain_report.windows == ((mg24.app_start, 32),)
    assert plain_report.crc32_verified is True
    assert plain_report.has_compressed_program is False
    assert plain_report.unchecked == ("image_authenticity",)

    raw_lz4 = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG_LZ4, struct.pack("<I", mg24.app_start) + b"lz4"),
            (efr32.Gbl3TagId.SIGNATURE, b"\x11" * 64),
        ]
    )
    lz4_report = efr32.inspect_gbl3_for_chip(raw_lz4, mg24)
    assert lz4_report.windows == ((mg24.app_start, 3),)
    assert lz4_report.crc32_verified is True
    assert lz4_report.has_compressed_program is True
    assert lz4_report.unchecked == ("compressed_program_write_extents", "ecdsa_p256_signature")

    seq_report = efr32.inspect_gbl3_for_chip(efr32.parse_gbl3_tags(raw_plain), mg24)
    assert seq_report.crc32_verified is False
    assert "container_crc32" in seq_report.unchecked

    assert efr32.inspect_gbl3_for_chip(bytearray(raw_plain), mg24) == plain_report
    assert efr32.inspect_gbl3_for_chip(memoryview(raw_plain), mg24) == plain_report


def test_extract_gbl3_metadata_returns_raw_opaque_payloads() -> None:
    hdr = struct.pack("<II", 0x03000000, 0)
    mg24 = efr32.EFR32MG24_1024K

    no_meta = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\xaa" * 16),
        ]
    )
    assert efr32.extract_gbl3_metadata(no_meta) == ()

    meta1 = b'{"fw_type":"zigbee_ncp"}'
    meta2 = b"\x00\x01\xfe\xffopaque-binary"
    with_meta = _make_gbl3(
        [
            (efr32.Gbl3TagId.HEADER, hdr),
            (efr32.Gbl3TagId.METADATA, meta1),
            (efr32.Gbl3TagId.PROG, struct.pack("<I", mg24.app_start) + b"\xaa" * 16),
            (efr32.Gbl3TagId.METADATA, meta2),
        ]
    )
    assert efr32.extract_gbl3_metadata(with_meta) == (meta1, meta2)
    assert efr32.extract_gbl3_metadata(memoryview(with_meta)) == (meta1, meta2)
