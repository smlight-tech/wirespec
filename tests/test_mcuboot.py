# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.mcuboot (MCUboot header, TLVs, and SHA-256 verification)."""

from __future__ import annotations

import hashlib
import struct

import pytest

from wirespec import mcuboot


def _pack_tlvs(magic: int, entries: list[tuple[int, bytes]]) -> bytes:
    body = b"".join(struct.pack("<HH", tlv_type, len(val)) + val for tlv_type, val in entries)
    return struct.pack("<HH", magic, 4 + len(body)) + body


def _make_mcuboot_image(
    payload: bytes = b"\xaa\x55\x11\x22" * 16,
    *,
    magic: int = mcuboot.MCUBOOT_MAGIC,
    load_addr: int = 0x00000000,
    hdr_size: int = mcuboot.MCUBOOT_HEADER_SIZE,
    flags: int = 0,
    version: tuple[int, int, int, int] = (1, 2, 3, 42),
    protected_tlvs: list[tuple[int, bytes]] | None = None,
    unprotected_tlvs: list[tuple[int, bytes]] | None = None,
    include_sha256: bool = True,
    sha256_override: bytes | None = None,
) -> bytes:
    prot_block = _pack_tlvs(mcuboot.TLV_PROT_INFO_MAGIC, protected_tlvs) if protected_tlvs else b""
    hdr = bytearray(
        struct.pack(
            "<IIHHIIBBHI4s",
            magic,
            load_addr,
            hdr_size,
            len(prot_block),
            len(payload),
            flags,
            version[0],
            version[1],
            version[2],
            version[3],
            b"\x00" * 4,
        )
    )
    if hdr_size > mcuboot.MCUBOOT_HEADER_SIZE:
        hdr.extend(b"\xff" * (hdr_size - mcuboot.MCUBOOT_HEADER_SIZE))

    hashed = bytes(hdr) + payload + prot_block
    all_unprot: list[tuple[int, bytes]] = list(unprotected_tlvs) if unprotected_tlvs else []
    if include_sha256:
        digest = sha256_override if sha256_override is not None else hashlib.sha256(hashed).digest()
        all_unprot.insert(0, (mcuboot.McubootTlvType.SHA256, digest))

    unprot_block = _pack_tlvs(mcuboot.TLV_INFO_MAGIC, all_unprot) if all_unprot else b""
    return hashed + unprot_block


def test_parse_mcuboot_without_tlvs_and_with_memoryview() -> None:
    raw = _make_mcuboot_image(include_sha256=False, load_addr=0x20000, flags=0x10)
    header = mcuboot.parse_mcuboot_header(memoryview(raw))
    assert header == mcuboot.McubootHeader(
        magic=mcuboot.MCUBOOT_MAGIC,
        load_addr=0x20000,
        hdr_size=32,
        protect_tlv_size=0,
        img_size=64,
        flags=0x10,
        version=mcuboot.McubootVersion(major=1, minor=2, revision=3, build_num=42),
    )

    img = mcuboot.parse_mcuboot_image(memoryview(raw))
    assert img.header == header
    assert img.protected_tlvs == ()
    assert img.tlvs == ()
    assert img.sha256 is None


def test_parse_mcuboot_with_protected_and_unprotected_tlvs() -> None:
    sec_cnt = struct.pack("<I", 7)
    keyhash = b"\x11" * 32
    sig = b"\x22" * 64
    raw = _make_mcuboot_image(
        hdr_size=512,
        protected_tlvs=[(mcuboot.McubootTlvType.SEC_CNT, sec_cnt)],
        unprotected_tlvs=[
            (mcuboot.McubootTlvType.KEYHASH, keyhash),
            (mcuboot.McubootTlvType.ECDSA_SIG, sig),
        ],
    )
    img = mcuboot.parse_mcuboot_image(raw)
    assert img.header.hdr_size == 512
    assert img.header.protect_tlv_size == 4 + 4 + 4
    assert img.protected_tlvs == (
        mcuboot.McubootTlv(tlv_type=mcuboot.McubootTlvType.SEC_CNT, value=sec_cnt, protected=True),
    )
    assert img.sha256 is not None
    assert len(img.sha256) == 32
    assert [t.tlv_type for t in img.tlvs] == [
        mcuboot.McubootTlvType.SHA256,
        mcuboot.McubootTlvType.KEYHASH,
        mcuboot.McubootTlvType.ECDSA_SIG,
    ]
    assert all(not t.protected for t in img.tlvs)

    # Flipping a byte inside protected TLVs invalidates SHA-256
    tampered = bytearray(raw)
    prot_offset = img.header.hdr_size + img.header.img_size + 8
    tampered[prot_offset] ^= 0x01
    with pytest.raises(mcuboot.McubootError, match="SHA-256"):
        mcuboot.parse_mcuboot_image(bytes(tampered))


def test_parse_mcuboot_header_and_bounds_errors() -> None:
    with pytest.raises(mcuboot.McubootError, match="too short"):
        mcuboot.parse_mcuboot_header(b"\x3d\xb8\xf3\x96" + b"\x00" * 27)

    bad_magic = _make_mcuboot_image(magic=0xDEADBEEF, include_sha256=False)
    with pytest.raises(mcuboot.McubootError, match="magic"):
        mcuboot.parse_mcuboot_header(bad_magic)

    bad_hdr_size = bytearray(_make_mcuboot_image(include_sha256=False))
    struct.pack_into("<H", bad_hdr_size, 8, 16)
    with pytest.raises(mcuboot.McubootError, match="hdr_size"):
        mcuboot.parse_mcuboot_header(bytes(bad_hdr_size))

    valid = _make_mcuboot_image(include_sha256=False)
    with pytest.raises(mcuboot.McubootError, match="truncated"):
        mcuboot.parse_mcuboot_image(valid[:-1])


def test_parse_mcuboot_tlv_and_sha256_errors() -> None:
    # Wrong protected TLV magic (0x6907 instead of 0x6908)
    wrong_prot_magic = bytearray(
        _make_mcuboot_image(
            protected_tlvs=[(mcuboot.McubootTlvType.SEC_CNT, b"\x01\x00\x00\x00")],
            include_sha256=False,
        )
    )
    struct.pack_into("<H", wrong_prot_magic, 32 + 64, mcuboot.TLV_INFO_MAGIC)
    with pytest.raises(mcuboot.McubootError, match="protected TLV magic"):
        mcuboot.parse_mcuboot_image(bytes(wrong_prot_magic))

    # protect_tlv_size mismatch vs it_tlv_tot
    prot_tot_mismatch = bytearray(
        _make_mcuboot_image(
            protected_tlvs=[(mcuboot.McubootTlvType.SEC_CNT, b"\x01\x00\x00\x00")],
            include_sha256=False,
        )
    )
    struct.pack_into("<H", prot_tot_mismatch, 10, 16)
    with pytest.raises(mcuboot.McubootError, match="truncated MCUboot protected TLV"):
        mcuboot.parse_mcuboot_image(bytes(prot_tot_mismatch))

    prot_inner_mismatch = bytearray(
        _make_mcuboot_image(
            protected_tlvs=[(mcuboot.McubootTlvType.SEC_CNT, b"\x01\x00\x00\x00")],
            include_sha256=False,
        )
    )
    struct.pack_into("<H", prot_inner_mismatch, 32 + 64 + 2, 8)
    with pytest.raises(mcuboot.McubootError, match="total size"):
        mcuboot.parse_mcuboot_image(bytes(prot_inner_mismatch))

    # Truncated TLV entry inside unprotected TLV block
    trunc_tlv = bytearray(_make_mcuboot_image(include_sha256=True))
    struct.pack_into("<H", trunc_tlv, 32 + 64 + 6, 64)
    with pytest.raises(mcuboot.McubootError, match="truncated MCUboot TLV"):
        mcuboot.parse_mcuboot_image(bytes(trunc_tlv))

    # Bad unprotected TLV magic
    bad_unprot_magic = bytearray(_make_mcuboot_image(include_sha256=True))
    struct.pack_into("<H", bad_unprot_magic, 32 + 64, 0xBEEF)
    with pytest.raises(mcuboot.McubootError, match="TLV magic"):
        mcuboot.parse_mcuboot_image(bytes(bad_unprot_magic))

    # Duplicate SHA256 TLV
    dup_sha = _make_mcuboot_image(
        unprotected_tlvs=[(mcuboot.McubootTlvType.SHA256, b"\x00" * 32)],
        include_sha256=True,
    )
    with pytest.raises(mcuboot.McubootError, match="at most one SHA256"):
        mcuboot.parse_mcuboot_image(dup_sha)

    # SHA256 inside protected TLVs
    prot_sha = _make_mcuboot_image(
        protected_tlvs=[(mcuboot.McubootTlvType.SHA256, b"\x00" * 32)],
        include_sha256=False,
    )
    with pytest.raises(mcuboot.McubootError, match="forbidden"):
        mcuboot.parse_mcuboot_image(prot_sha)

    # Invalid protect_tlv_size (1..3 bytes)
    bad_prot_sz = bytearray(_make_mcuboot_image(include_sha256=False))
    struct.pack_into("<H", bad_prot_sz, 10, 2)
    with pytest.raises(mcuboot.McubootError, match="protect_tlv_size"):
        mcuboot.parse_mcuboot_image(bytes(bad_prot_sz))

    # Truncated unprotected TLV header (< 4 bytes after payload)
    trunc_unprot_hdr = _make_mcuboot_image(include_sha256=False) + b"\x07\x69"
    with pytest.raises(mcuboot.McubootError, match="truncated MCUboot TLV info header"):
        mcuboot.parse_mcuboot_image(trunc_unprot_hdr)

    # Wrong SHA256 length
    short_sha = _make_mcuboot_image(
        include_sha256=False,
        unprotected_tlvs=[(mcuboot.McubootTlvType.SHA256, b"\x00" * 16)],
    )
    with pytest.raises(mcuboot.McubootError, match="32 bytes"):
        mcuboot.parse_mcuboot_image(short_sha)

    # SHA256 mismatch: strict fails, verify_sha256=False returns mismatching digest
    wrong_digest = b"\xde" * 32
    bad_sha = _make_mcuboot_image(sha256_override=wrong_digest)
    with pytest.raises(mcuboot.McubootError, match="SHA-256 verification failed"):
        mcuboot.parse_mcuboot_image(bad_sha, verify_sha256=True)
    parsed_unverified = mcuboot.parse_mcuboot_image(bad_sha, verify_sha256=False)
    assert parsed_unverified.sha256 == wrong_digest
    assert parsed_unverified.sha256_verified is False


def test_mcuboot_sha256_verified_flag() -> None:
    with_sha = _make_mcuboot_image(include_sha256=True)
    verified = mcuboot.parse_mcuboot_image(with_sha, verify_sha256=True)
    assert verified.sha256 is not None
    assert verified.sha256_verified is True

    skipped = mcuboot.parse_mcuboot_image(with_sha, verify_sha256=False)
    assert skipped.sha256 is not None
    assert skipped.sha256_verified is False

    assert mcuboot.McubootTlvMagic.INFO == mcuboot.TLV_INFO_MAGIC
    assert mcuboot.McubootTlvMagic.PROT_INFO == mcuboot.TLV_PROT_INFO_MAGIC
    assert mcuboot.parse_mcuboot_image(bytearray(with_sha), verify_sha256=True).sha256_verified is True

    no_sha = _make_mcuboot_image(include_sha256=False)
    parsed_no_sha = mcuboot.parse_mcuboot_image(no_sha, verify_sha256=True)
    assert parsed_no_sha.sha256 is None
    assert parsed_no_sha.sha256_verified is False
