# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.mcp (read-only stdio JSON-RPC / MCP server and all 5 tools)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import zipfile
import zlib
from collections.abc import Sequence
from pathlib import Path

import pytest

from wirespec import efr32, esp, mcp, mcuboot, sbl_f2


def _ihex_record(rec_type: int, addr16: int, payload: bytes) -> str:
    raw = bytes([len(payload), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type]) + payload
    cksum = (-sum(raw)) & 0xFF
    return ":" + (raw + bytes([cksum])).hex().upper()


def _make_ihex(blocks: list[tuple[int, bytes]], *, include_eof: bool = True) -> bytes:
    lines: list[str] = []
    cur_ela: int | None = None
    for base_addr, data in blocks:
        pos = 0
        while pos < len(data):
            addr = base_addr + pos
            ela = (addr >> 16) & 0xFFFF
            if ela != cur_ela:
                lines.append(_ihex_record(0x04, 0, struct.pack(">H", ela)))
                cur_ela = ela
            chunk_len = min(16, len(data) - pos, 0x10000 - (addr & 0xFFFF))
            lines.append(_ihex_record(0x00, addr & 0xFFFF, data[pos : pos + chunk_len]))
            pos += chunk_len
    if include_eof:
        lines.append(_ihex_record(0x01, 0, b""))
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def _make_mcuboot(
    payload: bytes = b"\xaa\x55\x11\x22" * 8,
    *,
    include_sha256: bool = True,
    corrupt_sha256: bool = False,
) -> bytes:
    sec_tlv = struct.pack("<HHI", mcuboot.McubootTlvType.SEC_CNT, 4, 1)
    prot_block = struct.pack("<HH", mcuboot.TLV_PROT_INFO_MAGIC, 4 + len(sec_tlv)) + sec_tlv
    hdr = struct.pack(
        "<IIHHIIBBHI4s",
        mcuboot.MCUBOOT_MAGIC,
        0x20000,
        32,
        len(prot_block),
        len(payload),
        0,
        2,
        1,
        0,
        99,
        b"\x00" * 4,
    )
    hashed = hdr + payload + prot_block
    if not include_sha256:
        return hashed
    digest = b"\xde" * 32 if corrupt_sha256 else hashlib.sha256(hashed).digest()
    sha_tlv = struct.pack("<HH", mcuboot.McubootTlvType.SHA256, 32) + digest
    unprot_block = struct.pack("<HH", mcuboot.TLV_INFO_MAGIC, 4 + len(sha_tlv)) + sha_tlv
    return hashed + unprot_block


def _make_esp_app(*, chip_id: int = 0, version: str = "v3.5.0") -> bytes:
    buf = bytearray(0x220)
    buf[0] = esp.ESP_IMAGE_MAGIC
    buf[1] = 2
    struct.pack_into("<H", buf, 12, chip_id)
    buf[23] = 1
    struct.pack_into(
        "<II8x32s32s16s16s32s",
        buf,
        esp.APP_DESC_OFFSET,
        esp.APP_DESC_MAGIC,
        0,
        version.encode("ascii"),
        b"wirespec-test",
        b"12:00:00",
        b"Dec  1 2026",
        b"v5.5.4",
    )
    return bytes(buf)


def _make_esp_full(*, chip_id: int = 0, boot_offset: int = 0x1000) -> bytes:
    buf = bytearray(b"\xff" * 0x10400)
    buf[boot_offset] = esp.ESP_IMAGE_MAGIC
    buf[boot_offset + 1] = 1
    struct.pack_into("<H", buf, boot_offset + 12, chip_id)
    buf[boot_offset + 23] = 1
    buf[boot_offset + esp.APP_DESC_OFFSET] = esp.BOOTLOADER_DESC_MAGIC

    entries = bytearray()
    for label, ptype, subtype, offset, size in (
        ("nvs", esp.PartitionType.DATA, esp.DataSubtype.NVS, 0x9000, 0x5000),
        ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000),
        ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x100000),
        ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_1, 0x110000, 0x100000),
    ):
        entries.extend(
            struct.pack(
                "<HBBII16sI",
                esp.ENTRY_MAGIC,
                ptype,
                subtype,
                offset,
                size,
                label.encode("ascii"),
                0,
            )
        )
    digest = hashlib.md5(entries).digest()
    entries.extend(struct.pack("<H14s16s", esp.MD5_MAGIC, b"\xff" * 14, digest))
    buf[esp.PARTITION_TABLE_OFFSET : esp.PARTITION_TABLE_OFFSET + len(entries)] = entries
    app = _make_esp_app(chip_id=chip_id)
    buf[0x10000 : 0x10000 + len(app)] = app
    return bytes(buf)


def _make_gbl3(tags: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for tag_id, payload in tags:
        out.extend(struct.pack("<II", tag_id, len(payload)))
        out.extend(payload)
    out.extend(struct.pack("<II", efr32.Gbl3TagId.END, 4))
    out.extend(struct.pack("<I", zlib.crc32(out) & 0xFFFFFFFF))
    return bytes(out)


def _rpc_call(
    tool_name: str,
    arguments: dict[str, object],
    req_id: int = 1,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> tuple[dict[str, object], bool]:
    resp = mcp.dispatch(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        allowed_roots=allowed_roots,
    )
    assert resp is not None
    result = resp["result"]
    assert isinstance(result, dict)
    is_err = bool(result["isError"])
    if not is_err:
        content = result["content"]
        assert isinstance(content, list) and len(content) == 1
        sc = result["structuredContent"]
        assert isinstance(sc, dict)
        assert content[0]["text"] != json.dumps(sc)
        return sc, False
    return result, True


def _assert_error_code(resp: dict[str, object] | None, code: int) -> None:
    assert resp is not None
    err = resp["error"]
    assert isinstance(err, dict)
    assert err["code"] == code


def test_mcp_protocol_lifecycle_and_errors() -> None:
    assert mcp.handle_line("   \n") is None

    _assert_error_code(mcp.handle_line("{broken"), -32700)
    _assert_error_code(mcp.handle_line("[]"), -32600)
    _assert_error_code(mcp.handle_line(json.dumps({"jsonrpc": "2.0", "id": 1})), -32600)
    _assert_error_code(mcp.handle_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "nope"})), -32601)

    assert mcp.handle_line(json.dumps({"jsonrpc": "2.0", "method": "nope"})) is None
    assert mcp.handle_line(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})) is None

    _assert_error_code(
        mcp.handle_line(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "missing"}})),
        -32602,
    )
    _assert_error_code(
        mcp.handle_line(json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping", "params": 123})),
        -32602,
    )
    _assert_error_code(
        mcp.handle_line(
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {"protocolVersion": 123}})
        ),
        -32602,
    )

    # Unsupported arbitrary protocolVersion must NOT be echoed back
    init_arbitrary = mcp.handle_line(
        json.dumps({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {"protocolVersion": "9999-01-01"}})
    )
    assert init_arbitrary is not None
    init_arb_res = init_arbitrary["result"]
    assert isinstance(init_arb_res, dict)
    assert init_arb_res["protocolVersion"] == mcp.DEFAULT_PROTOCOL_VERSION

    init_req = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26"},
    }
    requests = (
        "\n".join(
            [
                json.dumps(init_req),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": 12, "method": "tools/list"}),
            ]
        )
        + "\n"
    )
    out_buf = io.StringIO()
    mcp.serve(io.StringIO(requests), out_buf, allowed_roots=())
    lines = [json.loads(line) for line in out_buf.getvalue().splitlines()]
    assert len(lines) == 3
    assert lines[0]["id"] == 10
    assert lines[0]["result"]["protocolVersion"] == "2025-03-26"
    assert lines[0]["result"]["serverInfo"]["name"] == "wirespec-mcp"
    assert lines[1]["result"] == {}
    tool_names = [t["name"] for t in lines[2]["result"]["tools"]]
    assert tool_names == [
        "detect_format",
        "inspect_image",
        "validate_memory_map",
        "sbl_frame_encode",
        "sbl_frame_decode",
    ]


def test_mcp_detect_format_and_inspect_image(tmp_path: Path) -> None:
    mcuboot_ok = tmp_path / "ok.mcuboot.bin"
    mcuboot_ok.write_bytes(_make_mcuboot())
    mcuboot_bad = tmp_path / "bad.mcuboot.bin"
    mcuboot_bad.write_bytes(_make_mcuboot(corrupt_sha256=True))
    mcuboot_no_sha = tmp_path / "nosha.mcuboot.bin"
    mcuboot_no_sha.write_bytes(_make_mcuboot(include_sha256=False))

    det, is_err = _rpc_call("detect_format", {"path": str(mcuboot_ok)}, allowed_roots=[tmp_path])
    assert not is_err
    assert det["format"] == "MCUBOOT"
    assert det["format_value"] == "mcuboot"

    insp_ok, is_err = _rpc_call("inspect_image", {"path": str(mcuboot_ok)}, allowed_roots=[tmp_path])
    assert not is_err
    assert insp_ok["sha256_status"] == "valid"
    assert insp_ok["sha256_valid"] is True
    assert insp_ok["protected_tlv_types"] == ["SEC_CNT"]
    assert insp_ok["tlv_types"] == ["SHA256"]
    assert insp_ok["tlv_magics"] == ["0x6908", "0x6907"]
    assert insp_ok["ih_ver"] == {
        "major": 2,
        "minor": 1,
        "revision": 0,
        "build_num": 99,
        "string": "2.1.0+99",
    }

    insp_bad, is_err = _rpc_call("inspect_image", {"path": str(mcuboot_bad)}, allowed_roots=[tmp_path])
    assert not is_err
    assert insp_bad["sha256_status"] == "mismatch"
    assert insp_bad["sha256_valid"] is False

    insp_none, is_err = _rpc_call("inspect_image", {"path": str(mcuboot_no_sha)}, allowed_roots=[tmp_path])
    assert not is_err
    assert insp_none["sha256_status"] == "absent"
    assert insp_none["sha256_valid"] is None

    esp_app_path = tmp_path / "app.bin"
    esp_app_path.write_bytes(_make_esp_app(chip_id=9, version="v3.5.1"))
    esp_app_info, is_err = _rpc_call("inspect_image", {"path": str(esp_app_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert esp_app_info["format"] == "esp_app"
    assert esp_app_info["chip_name"] == "ESP32-S3"
    assert esp_app_info["is_bootloader"] is False
    app_desc = esp_app_info["app_description"]
    assert isinstance(app_desc, dict)
    assert app_desc["version"] == "v3.5.1"
    assert app_desc["project_name"] == "wirespec-test"
    assert app_desc["idf_version"] == "v5.5.4"

    esp_full_path = tmp_path / "full.bin"
    esp_full_path.write_bytes(_make_esp_full(chip_id=0, boot_offset=0x1000))
    esp_full_info, is_err = _rpc_call("inspect_image", {"path": str(esp_full_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert esp_full_info["format"] == "esp_full"
    assert esp_full_info["boot_offset"] == 0x1000
    pt = esp_full_info["partition_table"]
    assert isinstance(pt, dict)
    assert pt["ota_slots"] == ["app0", "app1"]

    gbl_path = tmp_path / "app.gbl"
    app_info_payload = struct.pack("<III", 0, 0x01020304, 0) + b"\x00" * 16
    btl_payload = b"\x00" * 8 + b"\xaa" * 64
    prog_payload = struct.pack("<I", efr32.EFR32MG24.app_start) + b"\x55" * 128
    gbl_path.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.APP_INFO, app_info_payload),
                (efr32.Gbl3TagId.BOOTLOADER, btl_payload),
                (efr32.Gbl3TagId.PROG, prog_payload),
            ]
        )
    )
    gbl_info, is_err = _rpc_call("inspect_image", {"path": str(gbl_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert gbl_info["app_version"] == 0x01020304
    assert gbl_info["bootloader_size"] == 64
    assert gbl_info["app_size"] == 128
    assert gbl_info["program_windows"] == [{"address": f"0x{efr32.EFR32MG24.app_start:08X}", "size": 128}]

    hex_path = tmp_path / "fw.hex"
    hex_path.write_bytes(_make_ihex([(0x0000, b"\x11" * 16), (0x0100, b"\x22" * 8)]))
    hex_stdlib, is_err = _rpc_call("inspect_image", {"path": str(hex_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert hex_stdlib["parser"] == "stdlib"
    assert hex_stdlib["extents"] == [[0, 16], [256, 264]]
    assert hex_stdlib["total_bytes"] == 24
    assert hex_stdlib["gap_count"] == 1
    assert hex_stdlib["has_eof"] is True

    elf_path = tmp_path / "fw.elf"
    elf_path.write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 40))
    elf_info, is_err = _rpc_call("inspect_image", {"path": str(elf_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert elf_info["ei_class"] == "ELF32"
    assert elf_info["e_machine"] == 40

    zip_path = tmp_path / "dfu.zip"
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"format-version": 1, "files": [{"file": "app.bin"}]}))
        zf.writestr("app.bin", _make_mcuboot())
    zip_path.write_bytes(zbuf.getvalue())
    zip_info, is_err = _rpc_call("inspect_image", {"path": str(zip_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert zip_info["format"] == "mcumgr_zip"
    assert zip_info["member_count"] == 2

    secret_raw = b"PRIVATE-RAW-TEXT-1234"
    raw_path = tmp_path / "notes.txt"
    raw_path.write_bytes(secret_raw)
    raw_det, is_err = _rpc_call("detect_format", {"path": str(raw_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert raw_det["format"] == "RAW_BIN"
    assert raw_det["magic_hex"] is None
    raw_insp, is_err = _rpc_call("inspect_image", {"path": str(raw_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert raw_insp["recognized"] is False
    assert secret_raw[:16].hex() not in json.dumps(raw_det)
    assert secret_raw[:16].hex() not in json.dumps(raw_insp)

    missing_res, is_err = _rpc_call(
        "detect_format", {"path": str(tmp_path / "does_not_exist.bin")}, allowed_roots=[tmp_path]
    )
    assert is_err
    assert "No such file" in str(missing_res["content"]) or "not found" in str(missing_res["content"]).lower()


def test_mcp_validate_memory_map_and_sbl_tools(tmp_path: Path) -> None:
    ccfg_m4f = bytearray(0x28)
    struct.pack_into("<I", ccfg_m4f, 0x00, (0xC5 << 24) | (1 << 16) | (15 << 8) | 0xC5)
    struct.pack_into("<I", ccfg_m4f, 0x04, 0x00000101)
    struct.pack_into("<I", ccfg_m4f, 0x14, 0x00000000)
    struct.pack_into("<IIII", ccfg_m4f, 0x18, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    p7_valid = tmp_path / "p7_valid.hex"
    p7_valid.write_bytes(_make_ihex([(0x0000, b"\x00" * 32), (sbl_f2.CC2652P7.bl_config_addr, bytes(ccfg_m4f))]))
    res, is_err = _rpc_call(
        "validate_memory_map", {"path": str(p7_valid), "profile": "cc2652p7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res["structural_ok"] is True
    assert res["integrity_verified"] is False
    assert res["authenticity_verified"] is False
    assert res["ccfg_validated"] is True
    unchecked = res["unchecked"]
    assert isinstance(unchecked, list)
    assert "image_integrity_digest" in unchecked

    p7_oob = tmp_path / "p7_oob.hex"
    p7_oob.write_bytes(_make_ihex([(sbl_f2.CC2652P7.flash_size, b"\x00" * 16)]))
    res_oob, is_err = _rpc_call(
        "validate_memory_map", {"path": str(p7_oob), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_oob["structural_ok"] is False
    oob_list = res_oob["out_of_bounds"]
    assert isinstance(oob_list, list)
    assert len(oob_list) == 1

    p7_partial_ccfg = tmp_path / "p7_partial.hex"
    partial_addr = sbl_f2.CC2652P7.flash_size - sbl_f2.CC2652P7.page_size
    p7_partial_ccfg.write_bytes(_make_ihex([(partial_addr, b"\xff" * 16)]))
    res_partial, is_err = _rpc_call(
        "validate_memory_map", {"path": str(p7_partial_ccfg), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_partial["structural_ok"] is False
    assert res_partial["ccfg_overlap"] is True

    bad_ccfg = bytearray(ccfg_m4f)
    struct.pack_into("<I", bad_ccfg, 0x00, 0xFFFFFFFF)
    p7_lockout = tmp_path / "p7_lockout.hex"
    p7_lockout.write_bytes(_make_ihex([(sbl_f2.CC2652P7.bl_config_addr, bytes(bad_ccfg))]))
    res_lock, is_err = _rpc_call(
        "validate_memory_map", {"path": str(p7_lockout), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_lock["structural_ok"] is False

    ccfg_m33 = bytearray(0x2C)
    struct.pack_into("<I", ccfg_m33, 0x00, (0xC5 << 24) | (1 << 16) | (15 << 8) | 0xC5)
    struct.pack_into("<I", ccfg_m33, 0x04, 0x00000101)
    struct.pack_into("<I", ccfg_m33, 0x08, 0x00000001)
    struct.pack_into("<I", ccfg_m33, 0x18, 0x00000000)
    struct.pack_into("<IIII", ccfg_m33, 0x1C, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)
    p10_valid = tmp_path / "p10_valid.hex"
    p10_valid.write_bytes(_make_ihex([(0x0000, b"\x00" * 32), (sbl_f2.CC2674P10.bl_config_addr, bytes(ccfg_m33))]))
    res_p10, is_err = _rpc_call(
        "validate_memory_map", {"path": str(p10_valid), "profile": "CC2674P10"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_p10["structural_ok"] is True
    assert res_p10["ccfg_validated"] is True

    gbl_ok = tmp_path / "mg24_ok.gbl"
    gbl_ok.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.PROG, struct.pack("<I", efr32.EFR32MG24.app_start) + b"\x00" * 16),
            ]
        )
    )
    res_efr_ok, is_err = _rpc_call(
        "validate_memory_map", {"path": str(gbl_ok), "profile": "EFR32MG24"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_efr_ok["structural_ok"] is True
    assert res_efr_ok["integrity_verified"] is True
    assert res_efr_ok["authenticity_verified"] is False

    gbl_lz4 = tmp_path / "mg24_lz4.gbl"
    gbl_lz4.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.PROG_LZ4, struct.pack("<I", efr32.EFR32MG24.app_start) + b"lz4data"),
            ]
        )
    )
    res_efr_lz4, is_err = _rpc_call(
        "validate_memory_map", {"path": str(gbl_lz4), "profile": "EFR32MG24"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_efr_lz4["structural_ok"] is True
    assert res_efr_lz4["integrity_verified"] is True
    lz4_unchecked = res_efr_lz4["unchecked"]
    assert isinstance(lz4_unchecked, list)
    assert "compressed_program_write_extents" in lz4_unchecked

    gbl_bad = tmp_path / "mg24_btl.gbl"
    gbl_bad.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.BOOTLOADER, b"\x00" * 16),
                (efr32.Gbl3TagId.PROG, struct.pack("<I", efr32.EFR32MG24.app_start) + b"\x00" * 16),
            ]
        )
    )
    res_efr_bad, is_err = _rpc_call(
        "validate_memory_map", {"path": str(gbl_bad), "profile": "EFR32MG24"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_efr_bad["structural_ok"] is False
    assert res_efr_bad["integrity_verified"] is False

    esp32_app = tmp_path / "esp32_app.bin"
    esp32_app.write_bytes(_make_esp_app(chip_id=0))
    res_esp_ok, is_err = _rpc_call(
        "validate_memory_map", {"path": str(esp32_app), "profile": "ESP32"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_esp_ok["structural_ok"] is True
    assert res_esp_ok["integrity_verified"] is False
    assert res_esp_ok["authenticity_verified"] is False

    res_esp_wrong, is_err = _rpc_call(
        "validate_memory_map", {"path": str(esp32_app), "profile": "ESP32-S3"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_esp_wrong["structural_ok"] is False

    mcuboot_ok = tmp_path / "ok.mcuboot"
    mcuboot_ok.write_bytes(_make_mcuboot())
    res_mcu_ok, is_err = _rpc_call(
        "validate_memory_map", {"path": str(mcuboot_ok), "profile": "MCUBOOT"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_mcu_ok["structural_ok"] is True
    assert res_mcu_ok["integrity_verified"] is True
    assert res_mcu_ok["authenticity_verified"] is False
    assert res_mcu_ok["unchecked"] == ["image_signature"]

    mcuboot_no_sha = tmp_path / "nosha.mcuboot"
    mcuboot_no_sha.write_bytes(_make_mcuboot(include_sha256=False))
    res_mcu_nosha, is_err = _rpc_call(
        "validate_memory_map", {"path": str(mcuboot_no_sha), "profile": "MCUBOOT"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_mcu_nosha["structural_ok"] is True
    assert res_mcu_nosha["integrity_verified"] is False
    assert res_mcu_nosha["authenticity_verified"] is False
    assert res_mcu_nosha["unchecked"] == ["sha256_tlv", "image_signature"]

    mcuboot_bad = tmp_path / "bad.mcuboot"
    mcuboot_bad.write_bytes(_make_mcuboot(corrupt_sha256=True))
    res_mcu_bad, is_err = _rpc_call(
        "validate_memory_map", {"path": str(mcuboot_bad), "profile": "MCUBOOT"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_mcu_bad["structural_ok"] is False
    assert res_mcu_bad["integrity_verified"] is False

    _, is_err = _rpc_call(
        "validate_memory_map", {"path": str(mcuboot_ok), "profile": "BOGUS_MCU"}, allowed_roots=[tmp_path]
    )
    assert is_err

    enc_28, is_err = _rpc_call("sbl_frame_encode", {"cmd": 0x28})
    assert not is_err
    assert enc_28["frame_hex"] == "032828"

    enc_2f, is_err = _rpc_call("sbl_frame_encode", {"cmd": 0x2F, "payload_hex": "0102"})
    assert not is_err
    assert enc_2f["frame_hex"] == "05322f0102"

    enc_custom, is_err = _rpc_call("sbl_frame_encode", {"cmd": 0xEE, "payload_hex": "dead"})
    assert not is_err
    assert enc_custom["checksum"] == 0x79
    assert enc_custom["frame_hex"] == "0579eedead"

    dec_2f, is_err = _rpc_call("sbl_frame_decode", {"frame_hex": "0000" + str(enc_2f["frame_hex"])})
    assert not is_err
    assert dec_2f["opcode"] == 0x2F
    assert dec_2f["f2_command"] == "DOWNLOAD_CRC"
    assert dec_2f["data_hex"] == "0102"

    dec_unknown, is_err = _rpc_call("sbl_frame_decode", {"frame_hex": str(enc_custom["frame_hex"])})
    assert not is_err
    assert dec_unknown["opcode"] == 0xEE
    assert dec_unknown["f2_command"] is None
    assert dec_unknown["data_hex"] == "dead"

    _, is_err = _rpc_call("sbl_frame_encode", {"cmd": True})
    assert is_err
    _, is_err = _rpc_call("sbl_frame_decode", {"frame_hex": "03ff28"})
    assert is_err
    _, is_err = _rpc_call("sbl_frame_decode", {"frame_hex": "zzzz"})
    assert is_err


def test_mcp_piped_subprocess(tmp_path: Path) -> None:
    sample = tmp_path / "sample.gbl"
    sample.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.PROG, struct.pack("<I", efr32.EFR32MG24.app_start) + b"\x00" * 8),
            ]
        )
    )
    req_init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}
    req_notify = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    req_det = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "detect_format", "arguments": {"path": str(sample)}},
    }
    req_enc = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "sbl_frame_encode", "arguments": {"cmd": 0x55}},
    }
    payload = "\n".join(json.dumps(req) for req in (req_init, req_notify, req_det, req_enc)) + "\n"

    src_dir = str(Path(__file__).resolve().parent.parent / "src")
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir

    proc = subprocess.run(
        [sys.executable, "-W", "error", "-m", "wirespec.mcp", "--allow-root", str(tmp_path)],
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
    )
    assert proc.stderr == ""
    responses = [json.loads(line) for line in proc.stdout.splitlines()]
    assert [r["id"] for r in responses] == [1, 2, 3]
    assert responses[1]["result"]["structuredContent"]["format"] == "GBL3"
    assert responses[2]["result"]["structuredContent"]["frame_hex"] == "035555"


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


def test_mcp_zip_security_and_validation_regressions(tmp_path: Path) -> None:
    # Forged file_size ZIP bomb (> 1 MiB decompressed manifest patched to 10 bytes)
    bomb_manifest = json.dumps({"files": [{"file": "app.bin"}], "pad": "A" * 1_100_000}).encode("utf-8")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", bomb_manifest)
        zf.writestr("app.bin", _make_mcuboot())
    oversized_zip = zbuf.getvalue()
    forged_bomb = _patch_zip_member(oversized_zip, "manifest.json", file_size=10)

    with pytest.raises(ValueError, match="exceeds"):
        mcp._inspect_mcumgr_zip(oversized_zip)
    with pytest.raises(ValueError):
        mcp._inspect_mcumgr_zip(forged_bomb)

    bomb_path = tmp_path / "bomb.zip"
    bomb_path.write_bytes(forged_bomb)
    det_bomb, is_err = _rpc_call("detect_format", {"path": str(bomb_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert det_bomb["format"] == "RAW_BIN"
    insp_bomb, is_err = _rpc_call("inspect_image", {"path": str(bomb_path)}, allowed_roots=[tmp_path])
    assert not is_err
    assert insp_bomb["format"] == "raw_bin"

    # Encrypted / unsupported method / corrupt DEFLATE ZIPs must raise ValueError cleanly
    base_buf = io.BytesIO()
    with zipfile.ZipFile(base_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps({"files": [{"file": "app.bin"}]}))
        zf.writestr("app.bin", _make_mcuboot())
    base_zip = base_buf.getvalue()

    for bad_zip in (
        _patch_zip_member(base_zip, "manifest.json", flags_or=0x0001),
        _patch_zip_member(base_zip, "manifest.json", compress_type=9),
        _patch_zip_member(base_zip, "manifest.json", corrupt_payload=True),
    ):
        with pytest.raises(ValueError, match="malformed MCUmgr ZIP"):
            mcp._inspect_mcumgr_zip(bad_zip)

    # Intel HEX validation regressions
    ccfg_m4f = bytearray(0x28)
    struct.pack_into("<I", ccfg_m4f, 0x00, (0xC5 << 24) | (1 << 16) | (15 << 8) | 0xC5)
    struct.pack_into("<I", ccfg_m4f, 0x04, 0x00000101)
    struct.pack_into("<I", ccfg_m4f, 0x14, 0x00000000)
    struct.pack_into("<IIII", ccfg_m4f, 0x18, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)

    no_eof_hex = tmp_path / "no_eof.hex"
    no_eof_hex.write_bytes(
        _make_ihex(
            [(0x0000, b"\x00" * 32), (sbl_f2.CC2652P7.bl_config_addr, bytes(ccfg_m4f))],
            include_eof=False,
        )
    )
    res_no_eof, is_err = _rpc_call(
        "validate_memory_map", {"path": str(no_eof_hex), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_no_eof["structural_ok"] is False
    errs_no_eof = res_no_eof["errors"]
    assert isinstance(errs_no_eof, list)
    assert any("EOF" in str(err) for err in errs_no_eof)

    nonzero_eof_bytes = _make_ihex([(0x0000, b"\x00" * 16)], include_eof=False) + (
        _ihex_record(0x01, 0x0001, b"") + "\r\n"
    ).encode("ascii")
    with pytest.raises(ValueError, match="0x0000"):
        mcp._parse_ihex_stdlib(nonzero_eof_bytes)
    nonzero_eof_path = tmp_path / "nonzero_eof.hex"
    nonzero_eof_path.write_bytes(nonzero_eof_bytes)
    res_nz, is_err = _rpc_call(
        "validate_memory_map", {"path": str(nonzero_eof_path), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_nz["structural_ok"] is False

    after_eof_bytes = _make_ihex([(0x0000, b"\x00" * 16)], include_eof=True) + (
        _ihex_record(0x00, 0x0010, b"\xaa") + "\r\n"
    ).encode("ascii")
    with pytest.raises(ValueError, match="after EOF"):
        mcp._parse_ihex_stdlib(after_eof_bytes)
    after_eof_path = tmp_path / "after_eof.hex"
    after_eof_path.write_bytes(after_eof_bytes)
    res_after, is_err = _rpc_call(
        "validate_memory_map", {"path": str(after_eof_path), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_after["structural_ok"] is False

    overlap_bytes = (
        "\r\n".join(
            [
                _ihex_record(0x00, 0x0000, b"\x11\x22\x33\x44"),
                _ihex_record(0x00, 0x0002, b"\xaa\xbb"),
                _ihex_record(0x01, 0x0000, b""),
            ]
        )
        + "\r\n"
    ).encode("ascii")
    with pytest.raises(ValueError, match="overlapping"):
        mcp._parse_ihex_stdlib(overlap_bytes)
    overlap_path = tmp_path / "overlap.hex"
    overlap_path.write_bytes(overlap_bytes)
    res_ov, is_err = _rpc_call(
        "validate_memory_map", {"path": str(overlap_path), "profile": "CC2652P7"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_ov["structural_ok"] is False

    # ESP_FULL must check ESP_IMAGE_MAGIC at OTA slot0 offset and fail if truncated before it
    bad_esp_full = bytearray(_make_esp_full(chip_id=0, boot_offset=0x1000))
    bad_esp_full[0x10000] = 0x00
    bad_esp_path = tmp_path / "bad_esp_full.bin"
    bad_esp_path.write_bytes(bytes(bad_esp_full))
    res_esp_full, is_err = _rpc_call(
        "validate_memory_map", {"path": str(bad_esp_path), "profile": "ESP32"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_esp_full["structural_ok"] is False
    errs_esp_full = res_esp_full["errors"]
    assert isinstance(errs_esp_full, list)
    assert any("magic" in str(err) for err in errs_esp_full)

    trunc_esp_path = tmp_path / "trunc_esp_full.bin"
    trunc_esp_path.write_bytes(bytes(bad_esp_full[:0x10000]))
    res_trunc_esp, is_err = _rpc_call(
        "validate_memory_map", {"path": str(trunc_esp_path), "profile": "ESP32"}, allowed_roots=[tmp_path]
    )
    assert not is_err
    assert res_trunc_esp["structural_ok"] is False
    trunc_errors = res_trunc_esp["errors"]
    assert isinstance(trunc_errors, list)
    assert any("truncated before app slot" in str(err) for err in trunc_errors)

    trunc_insp, is_err = _rpc_call("inspect_image", {"path": str(trunc_esp_path)}, allowed_roots=[tmp_path])
    assert not is_err
    first_slot = trunc_insp["first_ota_slot"]
    assert isinstance(first_slot, dict)
    assert first_slot["truncated"] is True


def test_mcp_filesystem_isolation_budgets_and_no_runpy_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    inside_fw = allowed / "fw.gbl"
    inside_fw.write_bytes(
        _make_gbl3(
            [
                (efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0)),
                (efr32.Gbl3TagId.PROG, struct.pack("<I", efr32.EFR32MG24.app_start) + b"\x00" * 8),
            ]
        )
    )
    outside_secret = outside / "secret.bin"
    outside_secret.write_bytes(b"TOP-SECRET-DATA")

    monkeypatch.delenv(mcp.ENV_ALLOWED_ROOTS, raising=False)

    # Zero configured roots: file reads refused, SBL encode remains enabled
    denied_det, is_err = _rpc_call("detect_format", {"path": str(inside_fw)})
    assert is_err
    assert mcp.ENV_ALLOWED_ROOTS in str(denied_det["content"])
    _, is_err = _rpc_call("sbl_frame_encode", {"cmd": 0x20})
    assert not is_err

    # Outside-root access and nonexistent outside probe yield identical containment error (no oracle)
    out_res1, is_err1 = _rpc_call("detect_format", {"path": str(outside_secret)}, allowed_roots=[allowed])
    out_res2, is_err2 = _rpc_call(
        "detect_format", {"path": str(outside / "missing_secret.bin")}, allowed_roots=[allowed]
    )
    trav_res, is_err3 = _rpc_call(
        "detect_format", {"path": str(allowed / ".." / "outside" / "secret.bin")}, allowed_roots=[allowed]
    )
    assert is_err1 and is_err2 and is_err3
    assert "outside configured allowed roots" in str(out_res1["content"])
    assert "outside configured allowed roots" in str(out_res2["content"])
    assert "outside configured allowed roots" in str(trav_res["content"])

    # Symlink leaf and symlink parent escaping allowed root are rejected
    if hasattr(os, "symlink"):
        leaf_link = allowed / "escape.bin"
        leaf_link.symlink_to(outside_secret)
        sym_leaf, is_err = _rpc_call("detect_format", {"path": str(leaf_link)}, allowed_roots=[allowed])
        assert is_err
        assert "symlinks" in str(sym_leaf["content"]).lower()

        dir_link = allowed / "subdir_link"
        dir_link.symlink_to(outside)
        sym_dir, is_err = _rpc_call("detect_format", {"path": str(dir_link / "secret.bin")}, allowed_roots=[allowed])
        assert is_err
        assert "symlinks" in str(sym_dir["content"]).lower()

    # Named FIFO inside allowed root fails without blocking
    if hasattr(os, "mkfifo"):
        fifo_path = allowed / "fifo.bin"
        os.mkfifo(fifo_path)
        fifo_res, is_err = _rpc_call("detect_format", {"path": str(fifo_path)}, allowed_roots=[allowed])
        assert is_err
        assert "not a regular file" in str(fifo_res["content"])

    # WIRESPEC_ALLOWED_ROOTS env var permits inspection, while explicit allowed_roots=() overrides env
    monkeypatch.setenv(mcp.ENV_ALLOWED_ROOTS, str(allowed))
    env_det, is_err = _rpc_call("detect_format", {"path": str(inside_fw)})
    assert not is_err
    assert env_det["format"] == "GBL3"
    _, is_err = _rpc_call("detect_format", {"path": str(inside_fw)}, allowed_roots=())
    assert is_err

    # Oversized stdio request line (> 1 MiB) yields -32600 without killing session
    oversized = '{"jsonrpc":"2.0","id":1,"method":"ping","pad":"' + ("x" * (1_048_576 + 128)) + '"}\n'
    followup = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}) + "\n"
    out_buf = io.StringIO()
    mcp.serve(io.StringIO(oversized + followup), out_buf, allowed_roots=())
    resps = [json.loads(line) for line in out_buf.getvalue().splitlines()]
    assert len(resps) == 2
    assert resps[0]["error"]["code"] == -32600
    assert resps[1] == {"jsonrpc": "2.0", "id": 99, "result": {}}

    # Resource budgets: IHEX segment cap (> 4096 non-contiguous chunks) & ZIP entry cap (> 1024 entries)
    lines_ihex: list[str] = []
    for idx in range(4097):
        addr = idx * 2
        lines_ihex.append(_ihex_record(0x00, addr & 0xFFFF, b"\xaa"))
    lines_ihex.append(_ihex_record(0x01, 0, b""))
    with pytest.raises(ValueError, match="segment limit"):
        mcp._parse_ihex_stdlib(("\n".join(lines_ihex) + "\n").encode("ascii"))

    zbuf_many = io.BytesIO()
    with zipfile.ZipFile(zbuf_many, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"files": [{"file": "app.bin"}]}))
        for idx in range(1025):
            zf.writestr(f"e_{idx}.bin", b"x")
    with pytest.raises(ValueError, match="entry limit"):
        mcp._inspect_mcumgr_zip(zbuf_many.getvalue())

    # Eager __init__ import isolation & -W error python -m wirespec.mcp --help
    src_dir = str(Path(__file__).resolve().parent.parent / "src")
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir

    subprocess.run(
        [sys.executable, "-c", "import sys, wirespec; assert 'wirespec.mcp' not in sys.modules"],
        env=env,
        check=True,
    )
    help_proc = subprocess.run(
        [sys.executable, "-W", "error", "-m", "wirespec.mcp", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
    )
    assert help_proc.stderr == ""
    assert "--allow-root" in help_proc.stdout
    assert mcp.ENV_ALLOWED_ROOTS in help_proc.stdout


def test_mcp_hardening_fail_closed_limits_and_ti_allow_raw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    fw_sample = allowed / "sample.bin"
    fw_sample.write_bytes(b"\x00" * 64)

    # 1. Fail closed when descriptor-relative open() is unavailable
    with monkeypatch.context() as m:
        m.setattr(os, "supports_dir_fd", set())
        res_nodirfd, is_err = _rpc_call("detect_format", {"path": str(fw_sample)}, allowed_roots=[allowed])
        assert is_err
        assert "descriptor-relative" in str(res_nodirfd["content"])

    # 2. JSON depth limits & RecursionError resilience (without rejecting braces inside strings)
    deep_line = ("[" * 5000) + ("]" * 5000) + "\n"
    followup = json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping"}) + "\n"
    out_buf = io.StringIO()
    mcp.serve(io.StringIO(deep_line + followup), out_buf, allowed_roots=())
    resps = [json.loads(line) for line in out_buf.getvalue().splitlines()]
    assert len(resps) == 2
    assert resps[0]["error"]["code"] == -32600
    assert "nesting depth" in resps[0]["error"]["message"]
    assert resps[1] == {"jsonrpc": "2.0", "id": 77, "result": {}}

    quoted_braces_resp = mcp.handle_line(
        json.dumps({"jsonrpc": "2.0", "id": 88, "method": "ping", "params": {"note": "{" * 100}})
    )
    assert quoted_braces_resp == {"jsonrpc": "2.0", "id": 88, "result": {}}

    deep_zip_buf = io.BytesIO()
    with zipfile.ZipFile(deep_zip_buf, "w") as zf:
        zf.writestr("manifest.json", "[" * 100 + "]" * 100)
        zf.writestr("app.bin", _make_mcuboot())
    with pytest.raises(ValueError, match="nesting depth"):
        mcp._inspect_mcumgr_zip(deep_zip_buf.getvalue())

    # 3. ZIP directory bounds enforced BEFORE zipfile.ZipFile parses the archive
    many_zip_buf = io.BytesIO()
    with zipfile.ZipFile(many_zip_buf, "w") as zf:
        zf.writestr("manifest.json", json.dumps({"files": [{"file": "app.bin"}]}))
        for idx in range(1025):
            zf.writestr(f"e_{idx}.bin", b"x")
    with monkeypatch.context() as m:

        def _fail_zipfile(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("zipfile.ZipFile must not be called for oversized ZIP directory")

        m.setattr(zipfile, "ZipFile", _fail_zipfile)
        with pytest.raises(ValueError, match="entry limit"):
            mcp._inspect_mcumgr_zip(many_zip_buf.getvalue())

    # 4. GBL3 tag count limit via inspect_image and validate_memory_map
    gbl_excess_tags: list[tuple[int, bytes]] = [(efr32.Gbl3TagId.HEADER, struct.pack("<II", 0x03000000, 0))]
    gbl_excess_tags.extend((efr32.Gbl3TagId.METADATA, b"") for _ in range(efr32.MAX_GBL3_TAGS))
    gbl_excess_path = allowed / "excess_tags.gbl"
    gbl_excess_path.write_bytes(_make_gbl3(gbl_excess_tags))

    _, is_err = _rpc_call("inspect_image", {"path": str(gbl_excess_path)}, allowed_roots=[allowed])
    assert is_err
    res_gbl_excess, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(gbl_excess_path), "profile": "EFR32MG24"},
        allowed_roots=[allowed],
    )
    assert not is_err
    assert res_gbl_excess["structural_ok"] is False
    gbl_errors = res_gbl_excess["errors"]
    assert isinstance(gbl_errors, list)
    assert any("tag limit" in str(e) for e in gbl_errors)

    # 5. TI F2 explicit allow_raw gate & malformed Intel HEX rejection
    malformed_hex = allowed / "malformed.hex"
    malformed_hex.write_bytes(b":020000040000FF\r\n")
    res_mal, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(malformed_hex), "profile": "CC2652P7"},
        allowed_roots=[allowed],
    )
    assert not is_err
    assert res_mal["structural_ok"] is False
    mal_errors = res_mal["errors"]
    assert isinstance(mal_errors, list)
    assert any("malformed Intel HEX" in str(e) for e in mal_errors)

    res_raw_denied, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(fw_sample), "profile": "CC2652P7"},
        allowed_roots=[allowed],
    )
    assert not is_err
    assert res_raw_denied["structural_ok"] is False
    raw_denied_errors = res_raw_denied["errors"]
    assert isinstance(raw_denied_errors, list)
    assert any("allow_raw=true" in str(e) for e in raw_denied_errors)

    res_raw_allowed, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(fw_sample), "profile": "CC2652P7", "allow_raw": True},
        allowed_roots=[allowed],
    )
    assert not is_err
    assert res_raw_allowed["structural_ok"] is True
    assert res_raw_allowed["integrity_verified"] is False
    raw_unchecked = res_raw_allowed["unchecked"]
    assert isinstance(raw_unchecked, list)
    assert "raw_binary_base_address_assumed_0x0" in raw_unchecked

    _, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(fw_sample), "profile": "EFR32MG24", "allow_raw": True},
        allowed_roots=[allowed],
    )
    assert is_err
    _, is_err = _rpc_call(
        "validate_memory_map",
        {"path": str(fw_sample), "profile": "CC2652P7", "allow_raw": "yes"},
        allowed_roots=[allowed],
    )
    assert is_err
