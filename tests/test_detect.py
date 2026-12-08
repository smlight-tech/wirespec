# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.detect (firmware format detection)."""

from __future__ import annotations

import io
import json
import struct
import zipfile

import pytest

import wirespec
from wirespec import detect, esp, mcuboot


def _esp_image_header(*, chip_id: int = 0, segments: int = 1, append_digest: int = 1) -> bytes:
    hdr = bytearray(24)
    hdr[0] = esp.ESP_IMAGE_MAGIC
    hdr[1] = segments
    struct.pack_into("<H", hdr, 12, chip_id)
    hdr[23] = append_digest
    return bytes(hdr)


def _mcumgr_zip(manifest: object, files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        if manifest is not None:
            raw = manifest if isinstance(manifest, bytes) else json.dumps(manifest).encode("utf-8")
            zf.writestr("manifest.json", raw)
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_top_level_reexports() -> None:
    assert wirespec.detect is detect
    assert wirespec.mcuboot is mcuboot
    assert wirespec.FirmwareFormat is detect.FirmwareFormat
    assert wirespec.detect_format is detect.detect_format


def test_detect_gbl3_mcuboot_elf_and_mcumgr_zip() -> None:
    gbl = struct.pack("<II", 0x03A617EB, 8) + b"\x00" * 8
    assert detect.detect_format(gbl) is detect.FirmwareFormat.GBL3
    assert detect.detect_format(gbl[:15]) is detect.FirmwareFormat.RAW_BIN

    payload = b"\x11" * 32
    mcu = (
        struct.pack(
            "<IIHHIIBBHI4s",
            mcuboot.MCUBOOT_MAGIC,
            0,
            32,
            0,
            len(payload),
            0,
            1,
            0,
            0,
            1,
            b"\x00" * 4,
        )
        + payload
    )
    assert detect.detect_format(mcu) is detect.FirmwareFormat.MCUBOOT
    assert detect.detect_format(memoryview(mcu)) is detect.FirmwareFormat.MCUBOOT

    # Corrupt MCUboot variants must fall through to RAW_BIN
    assert detect.detect_format(mcu[:31]) is detect.FirmwareFormat.RAW_BIN
    bad_hdr_sz = bytearray(mcu)
    struct.pack_into("<H", bad_hdr_sz, 8, 16)
    assert detect.detect_format(bytes(bad_hdr_sz)) is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(mcu[:-1]) is detect.FirmwareFormat.RAW_BIN

    # MCUmgr DFU ZIP
    good_zip = _mcumgr_zip({"files": [{"file": "zephyr.BIN"}]}, {"zephyr.BIN": mcu})
    assert detect.detect_format(good_zip) is detect.FirmwareFormat.MCUMGR_ZIP

    assert detect.detect_format(b"PK\x03\x04corrupt") is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(_mcumgr_zip(None, {"app.bin": mcu})) is detect.FirmwareFormat.RAW_BIN
    non_mcuboot_zip = _mcumgr_zip({"files": [{"file": "app.bin"}]}, {"app.bin": b"nope"})
    assert detect.detect_format(non_mcuboot_zip) is detect.FirmwareFormat.RAW_BIN

    # ELF
    assert detect.detect_format(b"\x7fELF\x01\x01\x01\x00") is detect.FirmwareFormat.ELF


def test_detect_esp_app_and_esp_full_disambiguation() -> None:
    # ESP_APP containing partition table magic at 0x8000 must still be detected as ESP_APP
    esp_app = bytearray(0x8040)
    esp_app[:24] = _esp_image_header(chip_id=9, segments=2, append_digest=1)
    struct.pack_into("<I", esp_app, esp.APP_DESC_OFFSET, esp.APP_DESC_MAGIC)
    esp_app[0x8000:0x8002] = b"\xaa\x50"
    assert detect.detect_format(bytes(esp_app)) is detect.FirmwareFormat.ESP_APP
    assert detect.detect_format(_esp_image_header(chip_id=0)) is detect.FirmwareFormat.ESP_APP

    # ESP_FULL at bootloader offsets 0x0, 0x1000, and 0x2000
    for boot_off in (0x0, 0x1000, 0x2000):
        full = bytearray(b"\xff" * 0x8040)
        full[boot_off : boot_off + 24] = _esp_image_header(chip_id=0 if boot_off == 0x1000 else 9)
        if boot_off == 0x0:
            full[esp.APP_DESC_OFFSET] = esp.BOOTLOADER_DESC_MAGIC
        full[0x8000:0x8002] = b"\xaa\x50"
        assert detect.detect_format(bytes(full)) is detect.FirmwareFormat.ESP_FULL

    # Invalid ESP headers must fall back to RAW_BIN
    assert detect.detect_format(_esp_image_header(chip_id=0x9999)) is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(_esp_image_header(chip_id=0, append_digest=0x42)) is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(_esp_image_header(chip_id=0, segments=0)) is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(_esp_image_header(chip_id=0)[:20]) is detect.FirmwareFormat.RAW_BIN


@pytest.mark.parametrize(
    ("blob", "expected"),
    [
        (b":020000040000FA\r\n:00000001FF\r\n", detect.FirmwareFormat.IHEX),
        (b"  \r\n\t:020000040000fa\n", detect.FirmwareFormat.IHEX),
        (b":hello\n", detect.FirmwareFormat.RAW_BIN),
        (b":00000001F\n", detect.FirmwareFormat.RAW_BIN),
        (b":020000040000FF\n", detect.FirmwareFormat.RAW_BIN),
        (b":05000000AA51\n", detect.FirmwareFormat.RAW_BIN),
        (b":00000009F7\n", detect.FirmwareFormat.RAW_BIN),
        (b":02 0000040000FA\n", detect.FirmwareFormat.RAW_BIN),
        (b"", detect.FirmwareFormat.RAW_BIN),
        (b"\x01\x02\x03\x04", detect.FirmwareFormat.RAW_BIN),
    ],
)
def test_detect_ihex_and_raw_bin(blob: bytes, expected: detect.FirmwareFormat) -> None:
    assert detect.detect_format(blob) is expected


def _patch_zip_member(
    raw_zip: bytes,
    member_name: str,
    *,
    flags_or: int | None = None,
    compress_type: int | None = None,
    file_size: int | None = None,
    corrupt_payload: bool = False,
) -> bytes:
    buf = bytearray(raw_zip)
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        info = zf.getinfo(member_name)
    lfh = info.header_offset
    assert buf[lfh : lfh + 4] == b"PK\x03\x04"

    name_bytes = member_name.encode("utf-8")
    cd_pos = 0
    cd_off: int | None = None
    while True:
        idx = buf.find(b"PK\x01\x02", cd_pos)
        if idx == -1:
            break
        nlen = struct.unpack_from("<H", buf, idx + 28)[0]
        if buf[idx + 46 : idx + 46 + nlen] == name_bytes:
            cd_off = idx
            break
        cd_pos = idx + 4
    assert cd_off is not None

    if flags_or is not None:
        lf_flags = struct.unpack_from("<H", buf, lfh + 6)[0] | flags_or
        cd_flags = struct.unpack_from("<H", buf, cd_off + 8)[0] | flags_or
        struct.pack_into("<H", buf, lfh + 6, lf_flags)
        struct.pack_into("<H", buf, cd_off + 8, cd_flags)
    if compress_type is not None:
        struct.pack_into("<H", buf, lfh + 8, compress_type)
        struct.pack_into("<H", buf, cd_off + 10, compress_type)
    if file_size is not None:
        struct.pack_into("<I", buf, lfh + 22, file_size)
        struct.pack_into("<I", buf, cd_off + 24, file_size)
    if corrupt_payload:
        lf_nlen, lf_xlen = struct.unpack_from("<HH", buf, lfh + 26)
        payload_off = lfh + 30 + lf_nlen + lf_xlen
        buf[payload_off] ^= 0xFF
        if payload_off + 1 < len(buf):
            buf[payload_off + 1] ^= 0xFF
    return bytes(buf)


def test_detect_mcumgr_zip_bomb_encryption_and_corruption() -> None:
    mcu = struct.pack("<I", mcuboot.MCUBOOT_MAGIC) + b"\x00" * (mcuboot.MCUBOOT_HEADER_SIZE - 4)
    bomb_manifest = json.dumps({"files": [{"file": "app.bin"}], "pad": "A" * 1_100_000}).encode("utf-8")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", bomb_manifest)
        zf.writestr("app.bin", mcu)
    forged_bomb = _patch_zip_member(zbuf.getvalue(), "manifest.json", file_size=10)
    assert detect.detect_format(forged_bomb) is detect.FirmwareFormat.RAW_BIN

    base_buf = io.BytesIO()
    small_manifest = json.dumps({"files": [{"file": "app.bin"}]}).encode("utf-8")
    with zipfile.ZipFile(base_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", small_manifest)
        zf.writestr("app.bin", mcu)
    base_zip = base_buf.getvalue()

    encrypted_zip = _patch_zip_member(base_zip, "manifest.json", flags_or=0x0001)
    assert detect.detect_format(encrypted_zip) is detect.FirmwareFormat.RAW_BIN

    unsupported_zip = _patch_zip_member(base_zip, "manifest.json", compress_type=9)
    assert detect.detect_format(unsupported_zip) is detect.FirmwareFormat.RAW_BIN

    corrupt_deflate_zip = _patch_zip_member(base_zip, "manifest.json", corrupt_payload=True)
    assert detect.detect_format(corrupt_deflate_zip) is detect.FirmwareFormat.RAW_BIN


def test_detect_mcumgr_zip_entry_budgets() -> None:
    mcu = struct.pack("<I", mcuboot.MCUBOOT_MAGIC) + b"\x00" * (mcuboot.MCUBOOT_HEADER_SIZE - 4)

    too_many_entries = io.BytesIO()
    with zipfile.ZipFile(too_many_entries, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"files": [{"file": "app.bin"}]}))
        zf.writestr("app.bin", mcu)
        for idx in range(1025):
            zf.writestr(f"extra_{idx}.txt", b"")
    assert detect.detect_format(too_many_entries.getvalue()) is detect.FirmwareFormat.RAW_BIN

    too_many_manifest_files = io.BytesIO()
    manifest_big_list = json.dumps({"files": [{"file": "app.bin"}] * 1025})
    with zipfile.ZipFile(too_many_manifest_files, "w") as zf:
        zf.writestr("manifest.json", manifest_big_list)
        zf.writestr("app.bin", mcu)
    assert detect.detect_format(too_many_manifest_files.getvalue()) is detect.FirmwareFormat.RAW_BIN


def test_detect_zip_preflight_bounds_and_json_depth(monkeypatch: pytest.MonkeyPatch) -> None:
    mcu = struct.pack("<I", mcuboot.MCUBOOT_MAGIC) + b"\x00" * (mcuboot.MCUBOOT_HEADER_SIZE - 4)

    too_many_entries = io.BytesIO()
    with zipfile.ZipFile(too_many_entries, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"files": [{"file": "app.bin"}]}))
        zf.writestr("app.bin", mcu)
        for idx in range(1025):
            zf.writestr(f"extra_{idx}.txt", b"")
    raw_many = too_many_entries.getvalue()

    # Forged low EOCD count with >1024 central directory headers must also be caught before ZipFile()
    forged_eocd = bytearray(raw_many)
    eocd_off = forged_eocd.rfind(b"PK\x05\x06")
    assert eocd_off != -1
    struct.pack_into("<HH", forged_eocd, eocd_off + 8, 1, 1)

    deep_json_zip = io.BytesIO()
    deep_manifest = ("[" * 100 + "]" * 100).encode("utf-8")
    with zipfile.ZipFile(deep_json_zip, "w") as zf:
        zf.writestr("manifest.json", deep_manifest)
        zf.writestr("app.bin", mcu)
    assert detect.detect_format(deep_json_zip.getvalue()) is detect.FirmwareFormat.RAW_BIN

    def _fail_zipfile(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("zipfile.ZipFile must not be called for out-of-budget ZIP directories")

    monkeypatch.setattr(zipfile, "ZipFile", _fail_zipfile)
    assert detect.detect_format(raw_many) is detect.FirmwareFormat.RAW_BIN
    assert detect.detect_format(bytes(forged_eocd)) is detect.FirmwareFormat.RAW_BIN
