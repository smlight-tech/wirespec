# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.xmodem (XMODEM-CRC wire framing and Gecko Bootloader UART parser)."""

from __future__ import annotations

import pytest

from wirespec import xmodem


def test_constants_and_error_hierarchy() -> None:
    assert xmodem.XMODEM_SOH == 0x01
    assert xmodem.XMODEM_EOT == 0x04
    assert xmodem.XMODEM_ACK == 0x06
    assert xmodem.XMODEM_NAK == 0x15
    assert xmodem.XMODEM_CAN == 0x18
    assert xmodem.XMODEM_C == 0x43
    assert xmodem.XMODEM_PAD == 0x1A
    assert xmodem.XMODEM_BLOCK_SIZE == 128
    assert xmodem.XMODEM_PACKET_SIZE == 133

    assert xmodem.GECKO_MENU_UPLOAD_GBL == b"1"
    assert xmodem.GECKO_MENU_RUN == b"2"
    assert xmodem.GECKO_MENU_EBL_INFO == b"3"

    assert issubclass(xmodem.XmodemError, ValueError)
    assert issubclass(xmodem.XmodemPacketError, xmodem.XmodemError)
    assert issubclass(xmodem.XmodemCrcError, xmodem.XmodemPacketError)


def test_xmodem_crc16_golden_vectors() -> None:
    assert xmodem.xmodem_crc16(b"") == 0x0000
    assert xmodem.xmodem_crc16(b"123456789") == 0x31C3
    assert xmodem.xmodem_crc16(bytearray(b"123456789")) == 0x31C3
    assert xmodem.xmodem_crc16(memoryview(b"123456789")) == 0x31C3
    assert xmodem.xmodem_crc16(b"\x00" * 128) == 0x0000


def test_encode_and_decode_packet_padding_and_wire_layout() -> None:
    payload = b"hello gecko"
    packet = xmodem.encode_xmodem_packet(1, payload)

    assert len(packet) == xmodem.XMODEM_PACKET_SIZE == 133
    assert packet[0] == xmodem.XMODEM_SOH
    assert packet[1] == 0x01
    assert packet[2] == 0xFE

    expected_block = payload + bytes([xmodem.XMODEM_PAD]) * (128 - len(payload))
    assert packet[3:131] == expected_block

    expected_crc = xmodem.xmodem_crc16(expected_block)
    assert packet[131] == (expected_crc >> 8) & 0xFF
    assert packet[132] == expected_crc & 0xFF

    decoded = xmodem.decode_xmodem_packet(packet)
    assert decoded == xmodem.XmodemPacket(block_num=1, data=expected_block)

    # Exact 128-byte payload receives no padding
    full_payload = bytes(range(128))
    full_packet = xmodem.encode_xmodem_packet(255, memoryview(full_payload))
    assert full_packet[1] == 0xFF
    assert full_packet[2] == 0x00
    assert xmodem.decode_xmodem_packet(bytearray(full_packet)) == xmodem.XmodemPacket(
        block_num=255,
        data=full_payload,
    )

    # Custom pad byte and empty payload
    custom_packet = xmodem.encode_xmodem_packet(256, b"", pad=0xFF)
    assert custom_packet[1] == 0x00
    assert custom_packet[2] == 0xFF
    assert xmodem.decode_xmodem_packet(custom_packet) == xmodem.XmodemPacket(
        block_num=0,
        data=b"\xff" * 128,
    )


def test_encode_packet_validation_errors() -> None:
    with pytest.raises(xmodem.XmodemPacketError, match="bool"):
        xmodem.encode_xmodem_packet(True, b"abc")
    with pytest.raises(xmodem.XmodemPacketError, match="non-negative"):
        xmodem.encode_xmodem_packet(-1, b"abc")
    with pytest.raises(xmodem.XmodemPacketError, match="bool"):
        xmodem.encode_xmodem_packet(1, b"abc", pad=False)
    with pytest.raises(xmodem.XmodemPacketError, match="uint8"):
        xmodem.encode_xmodem_packet(1, b"abc", pad=0x100)
    with pytest.raises(xmodem.XmodemPacketError, match="uint8"):
        xmodem.encode_xmodem_packet(1, b"abc", pad=-1)
    with pytest.raises(xmodem.XmodemPacketError, match="too large"):
        xmodem.encode_xmodem_packet(1, b"\x00" * (xmodem.XMODEM_BLOCK_SIZE + 1))


def test_decode_packet_error_cases() -> None:
    valid = xmodem.encode_xmodem_packet(7, b"payload")

    # Wrong length
    with pytest.raises(xmodem.XmodemPacketError, match="length"):
        xmodem.decode_xmodem_packet(valid[:-1])
    with pytest.raises(xmodem.XmodemPacketError, match="length"):
        xmodem.decode_xmodem_packet(valid + b"\x00")

    # Wrong SOH byte
    bad_soh = bytearray(valid)
    bad_soh[0] = 0x02
    with pytest.raises(xmodem.XmodemPacketError, match="start byte"):
        xmodem.decode_xmodem_packet(bad_soh)

    # Complement mismatch
    bad_comp = bytearray(valid)
    bad_comp[2] ^= 0x01
    with pytest.raises(xmodem.XmodemPacketError, match="complement"):
        xmodem.decode_xmodem_packet(bad_comp)

    # Bad CRC (corrupted data byte)
    bad_data = bytearray(valid)
    bad_data[10] ^= 0x80
    with pytest.raises(xmodem.XmodemCrcError, match="CRC-16 mismatch"):
        xmodem.decode_xmodem_packet(bad_data)

    # Bad CRC (corrupted wire CRC byte)
    bad_crc = bytearray(valid)
    bad_crc[-1] ^= 0x01
    with pytest.raises(xmodem.XmodemCrcError, match="CRC-16 mismatch"):
        xmodem.decode_xmodem_packet(bad_crc)


def test_iter_xmodem_packets_empty_and_wrap_around() -> None:
    assert list(xmodem.iter_xmodem_packets(b"")) == []

    with pytest.raises(xmodem.XmodemPacketError, match="uint8"):
        xmodem.iter_xmodem_packets(b"abc", pad=256)

    # 257 full blocks + 1 partial block = 258 blocks -> wraps 255 -> 0 -> 1 -> 2
    tail = b"END!"
    image = bytes(i & 0xFF for i in range(257 * xmodem.XMODEM_BLOCK_SIZE)) + tail
    packets = list(xmodem.iter_xmodem_packets(image))

    assert len(packets) == 258
    block_nums = [blk for blk, _ in packets]
    assert block_nums[0] == 1
    assert block_nums[254] == 255
    assert block_nums[255] == 0
    assert block_nums[256] == 1
    assert block_nums[257] == 2

    reconstructed = bytearray()
    for expected_blk, raw_pkt in packets:
        decoded = xmodem.decode_xmodem_packet(raw_pkt)
        assert decoded.block_num == expected_blk
        reconstructed.extend(decoded.data)

    assert bytes(reconstructed[: len(image)]) == image
    assert bytes(reconstructed[len(image) :]) == bytes([xmodem.XMODEM_PAD]) * (xmodem.XMODEM_BLOCK_SIZE - len(tail))


def test_gecko_banner_and_prompt_parsing() -> None:
    menu = "\r\nGecko Bootloader v2.04.01\r\n1. upload gbl\r\n2. run\r\n3. ebl info\r\nBL > "

    banner = xmodem.parse_gecko_banner(menu)
    assert banner == xmodem.GeckoBanner(version="2.04.01", raw="Gecko Bootloader v2.04.01")
    assert xmodem.parse_gecko_banner(menu.encode("ascii")) == banner
    assert xmodem.parse_gecko_banner(memoryview(b"\xff\x00Gecko Bootloader v1.12.00-rc1\r\n")) == (
        xmodem.GeckoBanner(version="1.12.00-rc1", raw="Gecko Bootloader v1.12.00-rc1")
    )

    assert xmodem.parse_gecko_banner("") is None
    assert xmodem.parse_gecko_banner("Gecko Bootloader v") is None
    assert xmodem.parse_gecko_banner(b"1. upload gbl\r\nBL > ") is None

    assert xmodem.has_gecko_prompt(menu) is True
    assert xmodem.has_gecko_prompt(b"BL >") is True
    assert xmodem.has_gecko_prompt("BL ") is False
    assert xmodem.has_gecko_prompt(b"1. upload gbl\r\n") is False


def test_gecko_upload_status_parsing() -> None:
    complete_text = "\r\nSerial upload complete\r\nBL > "
    complete = xmodem.parse_gecko_upload_status(complete_text)
    assert complete == xmodem.GeckoUploadStatus(
        complete=True,
        aborted=False,
        error_code=None,
        raw="Serial upload complete",
    )
    assert xmodem.parse_gecko_upload_status(complete_text.encode("ascii")) == complete

    aborted_multiline = b"\r\nSerial upload aborted\r\nError 0x1002\r\nBL > "
    aborted = xmodem.parse_gecko_upload_status(aborted_multiline)
    assert aborted == xmodem.GeckoUploadStatus(
        complete=False,
        aborted=True,
        error_code=0x1002,
        raw="Serial upload aborted\r\nError 0x1002",
    )

    aborted_inline = xmodem.parse_gecko_upload_status("Serial upload aborted (0x1002)")
    assert aborted_inline == xmodem.GeckoUploadStatus(
        complete=False,
        aborted=True,
        error_code=0x1002,
        raw="Serial upload aborted (0x1002)",
    )

    aborted_no_code = xmodem.parse_gecko_upload_status("Serial upload aborted\r\nBL > \r\n0x9999")
    assert aborted_no_code == xmodem.GeckoUploadStatus(
        complete=False,
        aborted=True,
        error_code=None,
        raw="Serial upload aborted",
    )

    # Rolling buffer with earlier abort followed by later complete returns latest status
    rolling = "Serial upload aborted\r\nError 0x1002\r\nBL > 1\r\nbegin upload\r\nSerial upload complete\r\nBL > "
    assert xmodem.parse_gecko_upload_status(rolling) == complete

    # Partial / incomplete text returns None
    assert xmodem.parse_gecko_upload_status("") is None
    assert xmodem.parse_gecko_upload_status("begin upload\r\nCCC") is None
    assert xmodem.parse_gecko_upload_status(b"Serial upload ") is None
