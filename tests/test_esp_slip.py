# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Golden wire-vector tests for pure SLIP framing and ESP32 ROM/stub bootloader codecs."""

from __future__ import annotations

import ast
import hashlib
import inspect
import struct
import sys

import pytest

from wirespec import esp


def test_slip_encode_and_deframe_golden() -> None:
    assert esp.slip_encode(b"") == b"\xc0\xc0"
    assert esp.slip_encode(b"\x01\x02\x03") == b"\xc0\x01\x02\x03\xc0"
    assert esp.slip_encode(b"\xc0\xdb\xdc\xdd") == b"\xc0\xdb\xdc\xdb\xdd\xdc\xdd\xc0"
    assert esp.slip_encode(bytearray(b"\xdb\xc0")) == b"\xc0\xdb\xdd\xdb\xdc\xc0"
    assert esp.slip_encode(memoryview(b"\xc0")) == b"\xc0\xdb\xdc\xc0"

    deframer = esp.SlipDeframer()
    # Consecutive 0xC0 delimiters produce no empty frames
    wire = b"\xc0\xc0\x01\xdb\xdc\xc0\xc0\xc0\x02\xdb\xdd\xc0\xc0"
    assert deframer.feed(wire) == [b"\x01\xc0", b"\x02\xdb"]

    # Chunked 1-byte-at-a-time feed
    frames: list[bytes] = []
    for idx in range(len(wire)):
        frames.extend(deframer.feed(wire[idx : idx + 1]))
    assert frames == [b"\x01\xc0", b"\x02\xdb"]

    # Explicit reset clears partial state
    assert deframer.feed(b"\xc0\xaa\xbb") == []
    deframer.reset()
    assert deframer.feed(b"\xc0\xcc\xc0") == [b"\xcc"]


def test_slip_deframer_errors_and_recovery() -> None:
    with pytest.raises(esp.SlipFrameError):
        esp.SlipDeframer(max_frame_size=0)
    with pytest.raises(esp.SlipFrameError):
        esp.SlipDeframer(max_frame_size=-5)
    with pytest.raises(esp.SlipFrameError):
        esp.SlipDeframer(max_frame_size=True)

    # Invalid escape byte (0xDB 0x00) raises and resets cleanly
    deframer = esp.SlipDeframer(max_frame_size=8)
    with pytest.raises(esp.SlipFrameError, match="invalid SLIP escape"):
        deframer.feed(b"\xc0\x01\xdb\x00\xc0")
    assert deframer.feed(b"\xc0\x09\x0a\xc0") == [b"\x09\x0a"]

    # Invalid escape byte (0xDB 0xC0) raises and resets cleanly
    with pytest.raises(esp.SlipFrameError, match="invalid SLIP escape"):
        deframer.feed(b"\xc0\x01\xdb\xc0")
    assert deframer.feed(b"\xc0\x0b\xc0") == [b"\x0b"]

    # Exact max_frame_size succeeds
    small = esp.SlipDeframer(max_frame_size=4)
    assert small.feed(esp.slip_encode(b"\x01\x02\x03\x04")) == [b"\x01\x02\x03\x04"]

    # Overflow on normal byte raises and resets cleanly
    with pytest.raises(esp.SlipFrameError, match="max_frame_size"):
        small.feed(esp.slip_encode(b"\x01\x02\x03\x04\x05"))
    assert small.feed(esp.slip_encode(b"\xaa\xbb")) == [b"\xaa\xbb"]

    # Overflow on escaped byte raises and resets cleanly
    with pytest.raises(esp.SlipFrameError, match="max_frame_size"):
        small.feed(esp.slip_encode(b"\x01\x02\x03\x04\xc0"))
    assert small.feed(esp.slip_encode(b"\xcc")) == [b"\xcc"]


def test_esp_command_opcodes_and_checksum() -> None:
    assert esp.EspCommand.FLASH_BEGIN.value == 0x02
    assert esp.EspCommand.FLASH_DATA.value == 0x03
    assert esp.EspCommand.FLASH_END.value == 0x04
    assert esp.EspCommand.MEM_BEGIN.value == 0x05
    assert esp.EspCommand.MEM_END.value == 0x06
    assert esp.EspCommand.MEM_DATA.value == 0x07
    assert esp.EspCommand.SYNC.value == 0x08
    assert esp.EspCommand.WRITE_REG.value == 0x09
    assert esp.EspCommand.READ_REG.value == 0x0A
    assert esp.EspCommand.SPI_SET_PARAMS.value == 0x0B
    assert esp.EspCommand.SPI_ATTACH.value == 0x0D
    assert esp.EspCommand.CHANGE_BAUDRATE.value == 0x0F
    assert esp.EspCommand.FLASH_DEFL_BEGIN.value == 0x10
    assert esp.EspCommand.FLASH_DEFL_DATA.value == 0x11
    assert esp.EspCommand.FLASH_DEFL_END.value == 0x12
    assert esp.EspCommand.SPI_FLASH_MD5.value == 0x13
    assert esp.EspCommand.GET_SECURITY_INFO.value == 0x14
    assert esp.EspCommand.ERASE_FLASH.value == 0xD0
    assert esp.EspCommand.ERASE_REGION.value == 0xD1
    assert esp.EspCommand.READ_FLASH.value == 0xD2
    assert esp.EspCommand.RUN_USER_CODE.value == 0xD3

    assert esp.esp_checksum(b"") == 0xEF
    assert esp.esp_checksum(b"\xc0\xdb\x01\x02") == 0xF7


def test_golden_wire_frames_core_commands() -> None:
    # SYNC
    sync_frame = esp.encode_esp_command(esp.EspCommand.SYNC, esp.encode_sync_payload())
    assert sync_frame == bytes.fromhex("c0 00 08 24 00 00 00 00 00 07 07 12 20 " + "55 " * 32 + "c0")

    # READ_REG(0x40001000)
    read_reg_frame = esp.encode_esp_command(
        esp.EspCommand.READ_REG,
        esp.encode_read_reg_payload(esp.CHIP_DETECT_MAGIC_REG_ADDR),
    )
    assert read_reg_frame == bytes.fromhex("c0 00 0a 04 00 00 00 00 00 00 10 00 40 c0")

    # WRITE_REG(0x3FF40014, 0x00000010, mask=0xFFFFFFFF, delay_us=5)
    write_reg_frame = esp.encode_esp_command(
        esp.EspCommand.WRITE_REG,
        esp.encode_write_reg_payload(0x3FF40014, 0x00000010, 0xFFFFFFFF, 5),
    )
    assert write_reg_frame == bytes.fromhex(
        "c0 00 09 10 00 00 00 00 00 14 00 f4 3f 10 00 00 00 ff ff ff ff 05 00 00 00 c0"
    )

    # CHANGE_BAUDRATE(921600, 115200) -> 0x000E1000, 0x0001C200
    baud_frame = esp.encode_esp_command(
        esp.EspCommand.CHANGE_BAUDRATE,
        esp.encode_change_baudrate_payload(921600, 115200),
    )
    assert baud_frame == bytes.fromhex("c0 00 0f 08 00 00 00 00 00 00 10 0e 00 00 c2 01 00 c0")

    # SPI_ATTACH (ROM 8 bytes vs stub 4 bytes)
    spi_rom_frame = esp.encode_esp_command(esp.EspCommand.SPI_ATTACH, esp.encode_spi_attach_payload(0, stub=False))
    assert spi_rom_frame == bytes.fromhex("c0 00 0d 08 00 00 00 00 00 00 00 00 00 00 00 00 00 c0")
    spi_stub_frame = esp.encode_esp_command(esp.EspCommand.SPI_ATTACH, esp.encode_spi_attach_payload(0, stub=True))
    assert spi_stub_frame == bytes.fromhex("c0 00 0d 04 00 00 00 00 00 00 00 00 00 c0")

    # SPI_SET_PARAMS (4MB flash: total=0x400000, block=0x10000, sector=0x1000, page=0x100, mask=0xFFFF)
    spi_params_frame = esp.encode_esp_command(
        esp.EspCommand.SPI_SET_PARAMS,
        esp.encode_spi_set_params_payload(0, 0x400000, 0x10000, 0x1000, 0x100, 0xFFFF),
    )
    assert spi_params_frame == bytes.fromhex(
        "c0 00 0b 18 00 00 00 00 00 00 00 00 00 00 00 40 00 00 00 01 00 00 10 00 00 00 01 00 00 ff ff 00 00 c0"
    )


def test_golden_wire_frames_flash_defl_mem_and_stub() -> None:
    # FLASH_BEGIN / FLASH_DATA / FLASH_END
    fb_frame = esp.encode_esp_command(
        esp.EspCommand.FLASH_BEGIN,
        esp.encode_flash_begin_payload(0x1000, 1, 0x1000, 0x10000),
    )
    assert fb_frame == bytes.fromhex("c0 00 02 10 00 00 00 00 00 00 10 00 00 01 00 00 00 00 10 00 00 00 00 01 00 c0")

    fd_payload, fd_csum = esp.encode_flash_data_payload(b"\xc0\xdb\x01\x02", 3)
    assert fd_csum == 0xF7
    fd_frame = esp.encode_esp_command(esp.EspCommand.FLASH_DATA, fd_payload, checksum=fd_csum)
    assert fd_frame == bytes.fromhex(
        "c0 00 03 14 00 f7 00 00 00 04 00 00 00 03 00 00 00 00 00 00 00 00 00 00 00 db dc db dd 01 02 c0"
    )

    assert esp.encode_esp_command(esp.EspCommand.FLASH_END, esp.encode_flash_end_payload(True)) == bytes.fromhex(
        "c0 00 04 04 00 00 00 00 00 00 00 00 00 c0"
    )
    assert esp.encode_esp_command(esp.EspCommand.FLASH_END, esp.encode_flash_end_payload(False)) == bytes.fromhex(
        "c0 00 04 04 00 00 00 00 00 01 00 00 00 c0"
    )

    # FLASH_DEFL_BEGIN / FLASH_DEFL_DATA / FLASH_DEFL_END
    fdb_frame = esp.encode_esp_command(
        esp.EspCommand.FLASH_DEFL_BEGIN,
        esp.encode_flash_defl_begin_payload(0x4000, 2, 0x4000, 0x0000),
    )
    assert fdb_frame == bytes.fromhex("c0 00 10 10 00 00 00 00 00 00 40 00 00 02 00 00 00 00 40 00 00 00 00 00 00 c0")

    fdd_payload, fdd_csum = esp.encode_flash_defl_data_payload(b"\x78\x9c", 0)
    assert fdd_csum == 0xEF ^ 0x78 ^ 0x9C
    fdd_frame = esp.encode_esp_command(esp.EspCommand.FLASH_DEFL_DATA, fdd_payload, checksum=fdd_csum)
    assert fdd_frame == bytes.fromhex(
        "c0 00 11 12 00 0b 00 00 00 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 78 9c c0"
    )

    assert esp.encode_esp_command(
        esp.EspCommand.FLASH_DEFL_END, esp.encode_flash_defl_end_payload(True)
    ) == bytes.fromhex("c0 00 12 04 00 00 00 00 00 00 00 00 00 c0")
    assert esp.encode_esp_command(
        esp.EspCommand.FLASH_DEFL_END, esp.encode_flash_defl_end_payload(False)
    ) == bytes.fromhex("c0 00 12 04 00 00 00 00 00 01 00 00 00 c0")

    # MEM_BEGIN / MEM_DATA / MEM_END
    mb_frame = esp.encode_esp_command(
        esp.EspCommand.MEM_BEGIN,
        esp.encode_mem_begin_payload(0x800, 1, 0x800, 0x40378000),
    )
    assert mb_frame == bytes.fromhex("c0 00 05 10 00 00 00 00 00 00 08 00 00 01 00 00 00 00 08 00 00 00 80 37 40 c0")

    md_payload, md_csum = esp.encode_mem_data_payload(b"\xde\xad", 1)
    assert md_csum == 0xEF ^ 0xDE ^ 0xAD
    md_frame = esp.encode_esp_command(esp.EspCommand.MEM_DATA, md_payload, checksum=md_csum)
    assert md_frame == bytes.fromhex(
        "c0 00 07 12 00 9c 00 00 00 02 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 de ad c0"
    )

    assert esp.encode_esp_command(
        esp.EspCommand.MEM_END, esp.encode_mem_end_payload(False, 0x40378000)
    ) == bytes.fromhex("c0 00 06 08 00 00 00 00 00 00 00 00 00 00 80 37 40 c0")
    assert esp.encode_esp_command(esp.EspCommand.MEM_END, esp.encode_mem_end_payload(True, 0)) == bytes.fromhex(
        "c0 00 06 08 00 00 00 00 00 01 00 00 00 00 00 00 00 c0"
    )

    # SPI_FLASH_MD5
    md5_frame = esp.encode_esp_command(
        esp.EspCommand.SPI_FLASH_MD5,
        esp.encode_spi_flash_md5_payload(0x10000, 0x2000),
    )
    assert md5_frame == bytes.fromhex("c0 00 13 10 00 00 00 00 00 00 00 01 00 00 20 00 00 00 00 00 00 00 00 00 00 c0")

    # Stub ERASE_REGION and READ_FLASH
    erase_frame = esp.encode_esp_command(
        esp.EspCommand.ERASE_REGION,
        esp.encode_erase_region_payload(0x10000, 0x4000),
    )
    assert erase_frame == bytes.fromhex("c0 00 d1 08 00 00 00 00 00 00 00 01 00 00 40 00 00 c0")

    read_frame = esp.encode_esp_command(
        esp.EspCommand.READ_FLASH,
        esp.encode_read_flash_payload(0x0000, 0x1000, 0x1000, 64),
    )
    assert read_frame == bytes.fromhex("c0 00 d2 10 00 00 00 00 00 00 00 00 00 00 10 00 00 00 10 00 00 40 00 00 00 c0")


def test_decode_esp_response_rom_and_stub() -> None:
    # ROM response (4-byte status trailer) for READ_REG returning ESP32-S3 magic 0x00000009
    rom_raw = struct.pack("<BBHI", 0x01, esp.EspCommand.READ_REG, 4, 0x00000009) + b"\x00\x00\x00\x00"
    rom_resp = esp.decode_esp_response(rom_raw, stub=False)
    assert rom_resp == esp.EspResponse(
        cmd=esp.EspCommand.READ_REG,
        size=4,
        value=0x00000009,
        data=b"",
        status=0,
        error=0,
    )

    # ROM response with data payload and non-zero status/error
    rom_err_raw = struct.pack("<BBHI", 0x01, esp.EspCommand.FLASH_DATA, 7, 0) + b"\xaa\xbb\xcc\x01\x07\x00\x00"
    rom_err = esp.decode_esp_response(rom_err_raw, stub=False)
    assert rom_err.data == b"\xaa\xbb\xcc"
    assert rom_err.status == 0x01
    assert rom_err.error == 0x07

    # Stub response (2-byte status trailer)
    stub_raw = struct.pack("<BBHI", 0x01, esp.EspCommand.SYNC, 2, 0x00000000) + b"\x00\x00"
    stub_resp = esp.decode_esp_response(stub_raw, stub=True)
    assert stub_resp == esp.EspResponse(
        cmd=esp.EspCommand.SYNC,
        size=2,
        value=0,
        data=b"",
        status=0,
        error=0,
    )

    # Error cases
    with pytest.raises(esp.EspBootloaderError, match="too short"):
        esp.decode_esp_response(b"\x01\x08\x04\x00")
    with pytest.raises(esp.EspBootloaderError, match="direction"):
        esp.decode_esp_response(struct.pack("<BBHI", 0x00, esp.EspCommand.SYNC, 4, 0) + b"\x00" * 4)
    with pytest.raises(esp.EspBootloaderError, match="length mismatch"):
        esp.decode_esp_response(struct.pack("<BBHI", 0x01, esp.EspCommand.SYNC, 6, 0) + b"\x00" * 4)
    with pytest.raises(esp.EspBootloaderError, match="status trailer"):
        esp.decode_esp_response(struct.pack("<BBHI", 0x01, esp.EspCommand.SYNC, 2, 0) + b"\x00\x00", stub=False)
    with pytest.raises(esp.EspBootloaderError, match="status trailer"):
        esp.decode_esp_response(struct.pack("<BBHI", 0x01, esp.EspCommand.SYNC, 1, 0) + b"\x00", stub=True)


def test_decode_spi_flash_md5_rom_and_stub() -> None:
    expected = hashlib.md5(b"wirespec-esp32").digest()
    hex_ascii = expected.hex().encode("ascii")

    # ROM returns 32-byte ASCII hex + 4-byte status
    rom_frame = struct.pack("<BBHI", 0x01, esp.EspCommand.SPI_FLASH_MD5, 36, 0) + hex_ascii + b"\x00\x00\x00\x00"
    assert esp.decode_spi_flash_md5(esp.decode_esp_response(rom_frame, stub=False)) == expected

    # Stub returns 16-byte raw digest + 2-byte status
    stub_frame = struct.pack("<BBHI", 0x01, esp.EspCommand.SPI_FLASH_MD5, 18, 0) + expected + b"\x00\x00"
    assert esp.decode_spi_flash_md5(esp.decode_esp_response(stub_frame, stub=True)) == expected

    # Wrong command
    wrong_cmd = esp.EspResponse(cmd=esp.EspCommand.SYNC, size=18, value=0, data=expected, status=0, error=0)
    with pytest.raises(esp.EspBootloaderError, match="SPI_FLASH_MD5"):
        esp.decode_spi_flash_md5(wrong_cmd)

    # Non-zero status
    failed = esp.EspResponse(cmd=esp.EspCommand.SPI_FLASH_MD5, size=18, value=0, data=expected, status=1, error=5)
    with pytest.raises(esp.EspBootloaderError, match="failed"):
        esp.decode_spi_flash_md5(failed)

    # Invalid length
    bad_len = esp.EspResponse(cmd=esp.EspCommand.SPI_FLASH_MD5, size=20, value=0, data=b"\x00" * 17, status=0, error=0)
    with pytest.raises(esp.EspBootloaderError, match="16 raw bytes"):
        esp.decode_spi_flash_md5(bad_len)

    # Non-hex 32-byte payload
    bad_hex = esp.EspResponse(cmd=esp.EspCommand.SPI_FLASH_MD5, size=36, value=0, data=b"z" * 32, status=0, error=0)
    with pytest.raises(esp.EspBootloaderError, match="ASCII hex"):
        esp.decode_spi_flash_md5(bad_hex)

    # Whitespace inside 32-byte hex payload
    ws_hex = esp.EspResponse(
        cmd=esp.EspCommand.SPI_FLASH_MD5, size=36, value=0, data=b"00 " * 10 + b"aa", status=0, error=0
    )
    with pytest.raises(esp.EspBootloaderError, match="whitespace"):
        esp.decode_spi_flash_md5(ws_hex)


def test_chip_detect_magic_constants() -> None:
    assert esp.CHIP_DETECT_MAGIC_REG_ADDR == 0x40001000
    assert esp.ESP_CHIP_BY_MAGIC[0x00F01D83] is esp.ESP32
    assert esp.ESP_CHIP_BY_MAGIC[0x000007C6] is esp.ESP32_S2
    assert esp.ESP_CHIP_BY_MAGIC[0x00000009] is esp.ESP32_S3
    assert esp.ESP_CHIP_BY_MAGIC[0x6921506F] is esp.ESP32_C3
    assert esp.ESP_CHIP_BY_MAGIC[0x1B31506F] is esp.ESP32_C3
    assert esp.ESP_CHIP_BY_MAGIC[0x6F51306F] is esp.ESP32_C2
    assert esp.ESP_CHIP_BY_MAGIC[0x2CE0806F] is esp.ESP32_C6
    assert esp.ESP_CHIP_BY_MAGIC[0xD7B73E80] is esp.ESP32_H2
    assert len(esp.ESP_CHIP_BY_MAGIC) == 8


def test_esp_bootloader_input_validation() -> None:
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_esp_command(True)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_esp_command(0x100)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_esp_command(esp.EspCommand.SYNC, checksum=True)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_esp_command(esp.EspCommand.SYNC, checksum=0x1_0000_0000)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_esp_command(esp.EspCommand.SYNC, b"\x00" * 0x10000)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_read_reg_payload(-1)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_read_reg_payload(True)
    with pytest.raises(esp.EspBootloaderError):
        esp.encode_flash_data_payload(b"\x00" * (0xFFFF - 15), 0)


def test_decode_security_info() -> None:
    # 20-byte ROM response (e.g. chip_id=0x00000020, eco_version=0)
    raw20 = bytes.fromhex("0000000000000000000014142000000000000000")
    resp20 = esp.EspResponse(cmd=esp.EspCommand.GET_SECURITY_INFO, size=24, value=0, data=raw20, status=0, error=0)
    info20 = esp.decode_security_info(resp20)
    assert info20 == esp.EspSecurityInfo(
        flags=0,
        flash_crypt_cnt=0,
        key_purposes=(0, 0, 0, 0, 0, 0x14, 0x14),
        chip_id=0x20,
        eco_version=0,
    )

    # 16-byte response (ESP32-S3 chip_id=9, no eco_version)
    raw16 = struct.pack("<IB7BI", 0x01, 2, 1, 2, 3, 4, 5, 6, 7, 9)
    resp16 = esp.EspResponse(cmd=esp.EspCommand.GET_SECURITY_INFO, size=20, value=0, data=raw16, status=0, error=0)
    info16 = esp.decode_security_info(resp16)
    assert info16.flags == 1
    assert info16.flash_crypt_cnt == 2
    assert info16.key_purposes == (1, 2, 3, 4, 5, 6, 7)
    assert info16.chip_id == 9
    assert info16.eco_version is None

    # 12-byte response (ESP32-S2 omits chip_id)
    raw12 = struct.pack("<IB7B", 0, 0, 0, 0, 0, 0, 0, 0, 0)
    resp12 = esp.EspResponse(cmd=esp.EspCommand.GET_SECURITY_INFO, size=16, value=0, data=raw12, status=0, error=0)
    info12 = esp.decode_security_info(resp12)
    assert info12.chip_id is None
    assert info12.eco_version is None

    # Errors
    with pytest.raises(esp.EspBootloaderError, match="expected GET_SECURITY_INFO"):
        esp.decode_security_info(
            esp.EspResponse(cmd=esp.EspCommand.SYNC, size=16, value=0, data=raw12, status=0, error=0)
        )
    with pytest.raises(esp.EspBootloaderError, match="failed with status"):
        esp.decode_security_info(
            esp.EspResponse(cmd=esp.EspCommand.GET_SECURITY_INFO, size=16, value=0, data=raw12, status=1, error=5)
        )
    with pytest.raises(esp.EspBootloaderError, match="too short"):
        esp.decode_security_info(
            esp.EspResponse(cmd=esp.EspCommand.GET_SECURITY_INFO, size=8, value=0, data=b"\x00" * 4, status=0, error=0)
        )


def test_esp_module_is_stdlib_only() -> None:
    source = inspect.getsource(esp)
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                assert top in sys.stdlib_module_names, f"non-stdlib import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "unexpected relative import in wirespec.esp"
            assert node.module is not None
            top = node.module.split(".", 1)[0]
            assert top in sys.stdlib_module_names, f"non-stdlib import: {node.module}"
