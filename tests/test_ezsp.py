# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.ezsp (Silicon Labs UG100 EZSP v4-v14+ probe & bootloader codecs)."""

from __future__ import annotations

import pytest

from wirespec import ezsp


def test_ezsp_error_hierarchy_and_constants() -> None:
    assert issubclass(ezsp.EzspError, ValueError)
    assert issubclass(ezsp.EzspFrameError, ezsp.EzspError)

    assert ezsp.EZSP_LEGACY_HEADER_LEN == 3
    assert ezsp.EZSP_EXTENDED_HEADER_LEN == 5
    assert ezsp.EzspCommandId.VERSION.value == 0x0000
    assert ezsp.EzspCommandId.GET_MFG_TOKEN.value == 0x000B
    assert ezsp.EzspCommandId.SET_MFG_TOKEN.value == 0x000C
    assert ezsp.EzspCommandId.GET_EUI64.value == 0x0026
    assert ezsp.EzspCommandId.INVALID_COMMAND.value == 0x0058
    assert ezsp.EzspCommandId.LAUNCH_STANDALONE_BOOTLOADER.value == 0x008F
    assert ezsp.EzspCommandId.GET_VALUE.value == 0x00AA
    assert ezsp.EzspCommandId.GET_TOKEN_DATA.value == 0x0102
    assert ezsp.EzspCommandId.SET_TOKEN_DATA.value == 0x0103
    assert ezsp.EzspStatus.SUCCESS.value == 0x00
    assert ezsp.EzspBootloaderMode.STANDALONE_BOOTLOADER_NORMAL_MODE.value == 0x00
    assert ezsp.EzspBootloaderMode.STANDALONE_BOOTLOADER_RECOVERY_MODE.value == 0x01
    assert ezsp.EzspValueId.VALUE_VERSION_INFO.value == 0x11
    assert ezsp.EzspMfgTokenId.MFG_CUSTOM_VERSION.value == 0x00
    assert ezsp.EzspMfgTokenId.MFG_STRING.value == 0x01
    assert ezsp.EzspMfgTokenId.MFG_BOARD_NAME.value == 0x02
    assert ezsp.EzspMfgTokenId.MFG_MANUF_ID.value == 0x03
    assert ezsp.EzspMfgTokenId.MFG_PHY_CONFIG.value == 0x04
    assert ezsp.EzspMfgTokenId.MFG_BOOTLOAD_AES_KEY.value == 0x05
    assert ezsp.EzspMfgTokenId.MFG_ASH_CONFIG.value == 0x06
    assert ezsp.EzspMfgTokenId.MFG_EZSP_STORAGE.value == 0x07
    assert ezsp.EzspMfgTokenId.STACK_CAL_DATA.value == 0x08
    assert ezsp.EzspMfgTokenId.MFG_CBKE_DATA.value == 0x09
    assert ezsp.EzspMfgTokenId.MFG_INSTALLATION_CODE.value == 0x0A
    assert ezsp.EzspMfgTokenId.STACK_CAL_FILTER.value == 0x0B
    assert ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64.value == 0x0C
    assert ezsp.EzspMfgTokenId.MFG_CTUNE.value == 0x0D
    assert ezsp.EzspNv3KeyId.CREATOR_STACK_RESTORED_EUI64.value == 0x0000_E12A
    assert ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64.value == 0x0001_E12A


def test_ezsp_legacy_and_extended_frame_roundtrip() -> None:
    # Legacy (v4-v7) 3-byte header: [seq, fc_lo, cmd_id_u8, *payload]
    legacy_wire = ezsp.encode_ezsp_frame(0x26, b"\xaa\xbb", seq=7, extended=False)
    assert legacy_wire == bytes.fromhex("07 00 26 aa bb")

    legacy_explicit = ezsp.decode_ezsp_frame(memoryview(legacy_wire), extended=False)
    assert legacy_explicit == ezsp.EzspFrame(
        seq=7,
        frame_id=0x0026,
        payload=b"\xaa\xbb",
        is_response=False,
        extended=False,
        frame_control_lo=0x00,
        frame_control_hi=0x00,
        overflow=False,
        truncated=False,
    )
    assert ezsp.decode_ezsp_frame(legacy_wire) == legacy_explicit

    # Extended (v8+) 5-byte header: [seq, fc_lo, fc_hi=0x01, cmd_lo, cmd_hi, *payload]
    ext_wire = ezsp.encode_ezsp_frame(0x012E, b"\x05", seq=0x12, extended=True)
    assert ext_wire == bytes.fromhex("12 00 01 2e 01 05")

    ext_explicit = ezsp.decode_ezsp_frame(bytearray(ext_wire), extended=True)
    assert ext_explicit == ezsp.EzspFrame(
        seq=0x12,
        frame_id=0x012E,
        payload=b"\x05",
        is_response=False,
        extended=True,
        frame_control_lo=0x00,
        frame_control_hi=0x01,
        overflow=False,
        truncated=False,
    )
    assert ezsp.decode_ezsp_frame(ext_wire) == ext_explicit


def test_ezsp_frame_control_flags_and_disambiguation() -> None:
    # Response with overflow (bit 0) and truncated (bit 1) set: fc_lo = 0x83
    rsp_wire = bytes.fromhex("05 83 01 58 00 34")
    rsp_frame = ezsp.decode_ezsp_frame(rsp_wire, extended=True)
    assert rsp_frame.seq == 5
    assert rsp_frame.is_response is True
    assert rsp_frame.overflow is True
    assert rsp_frame.truncated is True
    assert rsp_frame.frame_id == ezsp.EzspCommandId.INVALID_COMMAND
    assert rsp_frame.payload == bytes((ezsp.EzspStatus.ERROR_OVERFLOW,))

    # Command with sleepMode bits (0x03) set must NOT set overflow/truncated (UG100 Table 3-2)
    cmd_wire = bytes.fromhex("09 03 01 26 00")
    cmd_frame = ezsp.decode_ezsp_frame(cmd_wire, extended=True)
    assert cmd_frame.is_response is False
    assert cmd_frame.overflow is False
    assert cmd_frame.truncated is False
    assert cmd_frame.frame_control_lo == 0x03

    # Extended frame with security (0x80) + padding (0x40) + format v1 (0x01) = 0xC1
    sec_wire = bytes.fromhex("01 80 c1 26 00 11 22")
    sec_frame = ezsp.decode_ezsp_frame(sec_wire)
    assert sec_frame.extended is True
    assert sec_frame.frame_control_hi == 0xC1
    assert sec_frame.frame_id == ezsp.EzspCommandId.GET_EUI64
    assert sec_frame.payload == b"\x11\x22"

    # Explicit extended=False disambiguates legacy cmd_id 0x01 (getLibraryStatus)
    legacy_cmd_01 = bytes.fromhex("03 00 01 00 00 00")
    decoded = ezsp.decode_ezsp_frame(legacy_cmd_01, extended=False)
    assert decoded.extended is False
    assert decoded.frame_id == 0x0001
    assert decoded.payload == b"\x00\x00\x00"


def test_ezsp_version_handshake_legacy_to_extended() -> None:
    # Step 1: Host probes unknown NCP using legacy 3-byte version(4) command
    probe_req = ezsp.encode_version(4, seq=0)
    assert probe_req == bytes.fromhex("00 00 00 04")

    # Step 2: NCP replies in legacy format reporting protocolVersion=13, stackType=2, stackVersion=0x7410
    probe_rsp_wire = bytes.fromhex("00 80 00 0d 02 10 74")
    probe_rsp = ezsp.decode_ezsp_frame(probe_rsp_wire)
    assert probe_rsp.extended is False
    assert probe_rsp.is_response is True
    assert ezsp.decode_version_response(probe_rsp) == ezsp.EzspVersionInfo(
        protocol_version=13,
        stack_type=2,
        stack_version=0x7410,
    )

    # Step 3: Host confirms negotiated version >= 8 using extended 5-byte format
    confirm_req = ezsp.encode_version(13, seq=1, extended=True)
    assert confirm_req == bytes.fromhex("01 00 01 00 00 0d")

    # Step 4: NCP replies in extended format
    confirm_rsp_wire = bytes.fromhex("01 80 01 00 00 0d 02 10 74")
    confirm_rsp = ezsp.decode_ezsp_frame(confirm_rsp_wire)
    assert confirm_rsp.extended is True
    assert confirm_rsp.is_response is True
    assert ezsp.decode_version_response(confirm_rsp) == ezsp.EzspVersionInfo(
        protocol_version=13,
        stack_type=2,
        stack_version=0x7410,
    )


def test_ezsp_get_eui64_codec() -> None:
    assert ezsp.encode_get_eui64(seq=2, extended=True) == bytes.fromhex("02 00 01 26 00")
    assert ezsp.encode_get_eui64(seq=2, extended=False) == bytes.fromhex("02 00 26")

    eui64 = bytes.fromhex("88 77 66 55 44 33 22 11")
    rsp_wire = bytes.fromhex("02 80 01 26 00") + eui64
    rsp_frame = ezsp.decode_ezsp_frame(rsp_wire, extended=True)
    assert ezsp.decode_get_eui64_response(rsp_frame) == eui64


def test_ezsp_get_value_codec() -> None:
    req_ext = ezsp.encode_get_value(ezsp.EzspValueId.VALUE_VERSION_INFO, seq=3, extended=True)
    assert req_ext == bytes.fromhex("03 00 01 aa 00 11")
    req_leg = ezsp.encode_get_value(ezsp.EzspValueId.VALUE_VERSION_INFO, seq=3, extended=False)
    assert req_leg == bytes.fromhex("03 00 aa 11")
    # EZSP v16+ (UG600 §4): [valueId: u8, valueLength: u8]
    req_v16_default = ezsp.encode_get_value(
        ezsp.EzspValueId.VALUE_VERSION_INFO,
        seq=3,
        extended=True,
        protocol_version=16,
    )
    assert req_v16_default == bytes.fromhex("03 00 01 aa 00 11 ff")
    req_v16_sized = ezsp.encode_get_value(
        ezsp.EzspValueId.VALUE_VERSION_INFO,
        seq=3,
        extended=True,
        protocol_version=16,
        max_length=7,
    )
    assert req_v16_sized == bytes.fromhex("03 00 01 aa 00 11 07")
    req_v14_legacy = ezsp.encode_get_value(
        ezsp.EzspValueId.VALUE_VERSION_INFO,
        seq=3,
        extended=True,
        protocol_version=14,
    )
    assert req_v14_legacy == bytes.fromhex("03 00 01 aa 00 11")
    with pytest.raises(ezsp.EzspFrameError, match="max_length"):
        ezsp.encode_get_value(ezsp.EzspValueId.VALUE_VERSION_INFO, protocol_version=16, max_length=256)

    # Success response: status=0x00, valueLength=7, value=7-byte version struct
    ver_payload = bytes.fromhex("34 12 07 04 01 00 00")
    ok_wire = bytes.fromhex("03 80 01 aa 00 00 07") + ver_payload
    ok_frame = ezsp.decode_ezsp_frame(ok_wire, extended=True)
    assert ezsp.decode_get_value_response(ok_frame) == (ezsp.EzspStatus.SUCCESS, ver_payload)

    # Error response (v8-v13): status=ERROR_INVALID_ID (0x37), valueLength=0, value=b""
    err_wire = bytes.fromhex("03 80 01 aa 00 37 00")
    err_frame = ezsp.decode_ezsp_frame(err_wire, extended=True)
    assert ezsp.decode_get_value_response(err_frame, protocol_version=13) == (ezsp.EzspStatus.ERROR_INVALID_ID, b"")

    # EZSP v14+: 4-byte LE sl_status_t (SL_STATUS_OK = 0x00000000) + valueLength + value
    ok_v14_wire = bytes.fromhex("03 80 01 aa 00 00 00 00 00 07 34 12 07 04 01 00 00")
    ok_v14_frame = ezsp.decode_ezsp_frame(ok_v14_wire, extended=True)
    assert ezsp.decode_get_value_response(ok_v14_frame, protocol_version=14) == (ezsp.SL_STATUS_OK, ver_payload)

    # EZSP v14+ non-zero sl_status_t error (SL_STATUS_INVALID_PARAMETER = 0x00000021)
    err_v14_wire = bytes.fromhex("03 80 01 aa 00 21 00 00 00 00")
    err_v14_frame = ezsp.decode_ezsp_frame(err_v14_wire, extended=True)
    assert ezsp.decode_get_value_response(err_v14_frame, protocol_version=14) == (0x00000021, b"")

    short_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("03 80 01 aa 00 00 00 00 00"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="at least 5 bytes"):
        ezsp.decode_get_value_response(short_v14, protocol_version=14)


def test_ezsp_launch_standalone_bootloader_codec() -> None:
    # Default mode is recovery (0x01) in extended format
    default_req = ezsp.encode_launch_standalone_bootloader(seq=4)
    assert default_req == bytes.fromhex("04 00 01 8f 00 01")

    normal_req = ezsp.encode_launch_standalone_bootloader(
        ezsp.EzspBootloaderMode.STANDALONE_BOOTLOADER_NORMAL_MODE,
        seq=5,
        extended=False,
    )
    assert normal_req == bytes.fromhex("05 00 8f 00")

    ok_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 00"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(ok_rsp) == ezsp.EzspStatus.SUCCESS

    err_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 38"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(err_rsp, protocol_version=13) == (
        ezsp.EzspStatus.ERROR_INVALID_CALL
    )

    # EZSP v14+: 1-byte EmberStatus (EmberZNet v14-v19 silicon) or 4-byte LE sl_status_t (UG100 §13)
    ok_v14_1b = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 00"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(ok_v14_1b, protocol_version=14) == ezsp.SL_STATUS_OK

    err_v14_1b = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 01"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(err_v14_1b, protocol_version=14) == 0x01

    ok_v14_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 00 00 00 00"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(ok_v14_rsp, protocol_version=14) == ezsp.SL_STATUS_OK

    err_v14_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00 21 00 00 00"), extended=True)
    assert ezsp.decode_launch_standalone_bootloader_response(err_v14_rsp, protocol_version=14) == 0x00000021

    for bad_payload in (b"", b"\x00\x00", b"\x00\x00\x00", b"\x00\x00\x00\x00\x00"):
        bad_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("04 80 01 8f 00") + bad_payload, extended=True)
        with pytest.raises(ezsp.EzspFrameError, match="1 or 4 bytes"):
            ezsp.decode_launch_standalone_bootloader_response(bad_v14, protocol_version=14)


def test_ezsp_validation_and_malformed_frames() -> None:
    # Encoding validation
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_ezsp_frame(0x00, seq=True)
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_ezsp_frame(False)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_ezsp_frame(0x0100, extended=False)
    with pytest.raises(ezsp.EzspFrameError, match="uint16"):
        ezsp.encode_ezsp_frame(0x10000, extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_ezsp_frame(0x00, seq=256)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_version(256)
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_version(True)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_get_value(256)
    with pytest.raises(ezsp.EzspFrameError, match="0 or 1"):
        ezsp.encode_launch_standalone_bootloader(2)
    with pytest.raises(ezsp.EzspFrameError, match="0 or 1"):
        ezsp.encode_launch_standalone_bootloader(-1)
    with pytest.raises(ezsp.EzspFrameError, match="0 or 1"):
        ezsp.encode_launch_standalone_bootloader(True)
    with pytest.raises(ezsp.EzspFrameError, match="0 or 1"):
        ezsp.encode_launch_standalone_bootloader(False)

    # Truncated and malformed frames
    with pytest.raises(ezsp.EzspFrameError, match="at least 3 bytes"):
        ezsp.decode_ezsp_frame(b"\x00\x80")
    with pytest.raises(ezsp.EzspFrameError, match="at least 5 bytes"):
        ezsp.decode_ezsp_frame(b"\x00\x80\x01\x00", extended=True)
    for bad_fc_hi in (0x00, 0x02, 0x03):
        with pytest.raises(ezsp.EzspFrameError, match="frame format version"):
            ezsp.decode_ezsp_frame(bytes((0x00, 0x80, bad_fc_hi, 0x00, 0x00)), extended=True)

    # Command-vs-response and mismatched frame_id checks
    cmd_version = ezsp.decode_ezsp_frame(ezsp.encode_version(4))
    with pytest.raises(ezsp.EzspFrameError, match="command frame"):
        ezsp.decode_version_response(cmd_version)

    invalid_cmd_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 58 00 31"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_version_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_get_eui64_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_get_value_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_launch_standalone_bootloader_response(invalid_cmd_rsp)

    # Payload length mismatches on typed decoders
    short_ver = ezsp.decode_ezsp_frame(bytes.fromhex("00 80 00 0d 02 10"), extended=False)
    with pytest.raises(ezsp.EzspFrameError, match="4 bytes"):
        ezsp.decode_version_response(short_ver)

    short_eui = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 26 00 01 02 03"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="8 bytes"):
        ezsp.decode_get_eui64_response(short_eui)

    short_val_hdr = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 aa 00 00"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="at least 2 bytes"):
        ezsp.decode_get_value_response(short_val_hdr)

    mismatch_val = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 aa 00 00 04 aa bb"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="length mismatch"):
        ezsp.decode_get_value_response(mismatch_val)

    trailing_val = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 aa 00 00 01 aa bb"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="length mismatch"):
        ezsp.decode_get_value_response(trailing_val)

    empty_bl = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 8f 00"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="1 byte"):
        ezsp.decode_launch_standalone_bootloader_response(empty_bl)

    long_bl = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 8f 00 00 01"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="1 byte"):
        ezsp.decode_launch_standalone_bootloader_response(long_bl)


def test_ezsp_mfg_token_codecs() -> None:
    eui64 = bytes.fromhex("88 77 66 55 44 33 22 11")

    # getMfgToken (0x000B) for MFG_CUSTOM_EUI_64 (0x0C)
    assert ezsp.encode_get_mfg_token(ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64, seq=6, extended=True) == bytes.fromhex(
        "06 00 01 0b 00 0c"
    )
    assert ezsp.encode_get_mfg_token(ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64, seq=6, extended=False) == bytes.fromhex(
        "06 00 0b 0c"
    )

    # getMfgToken response: 8-byte LE EUI-64 and empty RCP response (0x00)
    rsp_eui = ezsp.decode_ezsp_frame(bytes.fromhex("06 80 01 0b 00 08 88 77 66 55 44 33 22 11"), extended=True)
    assert ezsp.decode_get_mfg_token_response(rsp_eui) == eui64

    rsp_empty = ezsp.decode_ezsp_frame(bytes.fromhex("06 80 01 0b 00 00"), extended=True)
    assert ezsp.decode_get_mfg_token_response(rsp_empty) == b""

    # getMfgToken malformed responses
    for bad_wire, match in (
        ("06 80 01 0b 00", "at least 1 byte"),
        ("06 80 01 0b 00 08 88 77", "length mismatch"),
        ("06 80 01 0b 00 01 88 77", "length mismatch"),
    ):
        bad_frame = ezsp.decode_ezsp_frame(bytes.fromhex(bad_wire), extended=True)
        with pytest.raises(ezsp.EzspFrameError, match=match):
            ezsp.decode_get_mfg_token_response(bad_frame)

    # setMfgToken (0x000C) for MFG_CUSTOM_EUI_64 (0x0C) with 8-byte LE EUI-64
    assert ezsp.encode_set_mfg_token(
        ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64, eui64, seq=7, extended=True
    ) == bytes.fromhex("07 00 01 0c 00 0c 08 88 77 66 55 44 33 22 11")
    assert ezsp.encode_set_mfg_token(
        ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64, memoryview(eui64), seq=7, extended=False
    ) == bytes.fromhex("07 00 0c 0c 08 88 77 66 55 44 33 22 11")

    # setMfgToken response: v8-v13 1-byte EmberStatus
    ok_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00 00"), extended=True)
    assert ezsp.decode_set_mfg_token_response(ok_v13) == ezsp.EzspStatus.SUCCESS
    err_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00 01"), extended=True)
    assert ezsp.decode_set_mfg_token_response(err_v13, protocol_version=13) == 0x01

    # setMfgToken response: v14+ 4-byte LE sl_status_t
    ok_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00 00 00 00 00"), extended=True)
    assert ezsp.decode_set_mfg_token_response(ok_v14, protocol_version=14) == ezsp.SL_STATUS_OK
    err_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00 21 00 00 00"), extended=True)
    assert ezsp.decode_set_mfg_token_response(err_v14, protocol_version=14) == 0x00000021

    # setMfgToken bad response lengths and encoding validation
    for bad_payload in (b"", b"\x00\x00"):
        bad_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00") + bad_payload, extended=True)
        with pytest.raises(ezsp.EzspFrameError, match="1 byte"):
            ezsp.decode_set_mfg_token_response(bad_v13, protocol_version=13)

    for bad_payload in (b"", b"\x00", b"\x00\x00\x00", b"\x00\x00\x00\x00\x00"):
        bad_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("07 80 01 0c 00") + bad_payload, extended=True)
        with pytest.raises(ezsp.EzspFrameError, match="4 bytes"):
            ezsp.decode_set_mfg_token_response(bad_v14, protocol_version=14)

    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_get_mfg_token(0x100)
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_get_mfg_token(True)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_set_mfg_token(ezsp.EzspMfgTokenId.MFG_CUSTOM_EUI_64, b"\x00" * 256)
    with pytest.raises(ezsp.EzspFrameError, match="protocol_version"):
        ezsp.decode_set_mfg_token_response(ok_v13, protocol_version=3)


def test_ezsp_token_data_codecs() -> None:
    eui64 = bytes.fromhex("88 77 66 55 44 33 22 11")

    # getTokenData (0x0102) for CREATOR_STACK_RESTORED_EUI64 and NVM3KEY_STACK_RESTORED_EUI64
    assert ezsp.encode_get_token_data(ezsp.EzspNv3KeyId.CREATOR_STACK_RESTORED_EUI64, seq=8) == bytes.fromhex(
        "08 00 01 02 01 2a e1 00 00 00 00 00 00"
    )
    assert ezsp.encode_get_token_data(ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, 3, seq=9) == bytes.fromhex(
        "09 00 01 02 01 2a e1 01 00 03 00 00 00"
    )

    # setTokenData (0x0103) for CREATOR_STACK_RESTORED_EUI64 and NVM3KEY_STACK_RESTORED_EUI64
    assert ezsp.encode_set_token_data(
        ezsp.EzspNv3KeyId.CREATOR_STACK_RESTORED_EUI64, 0, eui64, seq=0x0A
    ) == bytes.fromhex("0a 00 01 03 01 2a e1 00 00 00 00 00 00 08 00 00 00 88 77 66 55 44 33 22 11")
    assert ezsp.encode_set_token_data(
        ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, 0, bytearray(eui64), seq=0x0B
    ) == bytes.fromhex("0b 00 01 03 01 2a e1 01 00 00 00 00 00 08 00 00 00 88 77 66 55 44 33 22 11")

    # Command IDs > 0xFF must reject legacy (extended=False) framing
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_get_token_data(ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, extended=False)
    with pytest.raises(ezsp.EzspFrameError, match="uint8"):
        ezsp.encode_set_token_data(ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, 0, eui64, extended=False)

    # uint32 / bool validation on token and index
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_get_token_data(True)
    with pytest.raises(ezsp.EzspFrameError, match="bool"):
        ezsp.encode_get_token_data(ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, False)
    with pytest.raises(ezsp.EzspFrameError, match="uint32"):
        ezsp.encode_get_token_data(-1)
    with pytest.raises(ezsp.EzspFrameError, match="uint32"):
        ezsp.encode_get_token_data(0x1_0000_0000)
    with pytest.raises(ezsp.EzspFrameError, match="uint32"):
        ezsp.encode_set_token_data(ezsp.EzspNv3KeyId.NVM3KEY_STACK_RESTORED_EUI64, 0x1_0000_0000, eui64)

    # decode_get_token_data_response: v13 OK + 8B EUI64, v13 non-OK omitted value, v13 non-OK with LVBytes32
    ok_v13 = ezsp.decode_ezsp_frame(
        bytes.fromhex("08 80 01 02 01 00 08 00 00 00 88 77 66 55 44 33 22 11"), extended=True
    )
    assert ezsp.decode_get_token_data_response(ok_v13, protocol_version=13) == (0x00, eui64)

    err_v13_omitted = ezsp.decode_ezsp_frame(bytes.fromhex("08 80 01 02 01 01"), extended=True)
    assert ezsp.decode_get_token_data_response(err_v13_omitted, protocol_version=13) == (0x01, b"")

    err_v13_lv32 = ezsp.decode_ezsp_frame(bytes.fromhex("08 80 01 02 01 01 00 00 00 00"), extended=True)
    assert ezsp.decode_get_token_data_response(err_v13_lv32, protocol_version=13) == (0x01, b"")

    # decode_get_token_data_response: v14+ OK 4B sl_status_t + 8B EUI64, v14+ non-OK omitted value
    ok_v14 = ezsp.decode_ezsp_frame(
        bytes.fromhex("08 80 01 02 01 00 00 00 00 08 00 00 00 88 77 66 55 44 33 22 11"), extended=True
    )
    assert ezsp.decode_get_token_data_response(ok_v14, protocol_version=14) == (ezsp.SL_STATUS_OK, eui64)

    err_v14_omitted = ezsp.decode_ezsp_frame(bytes.fromhex("08 80 01 02 01 21 00 00 00"), extended=True)
    assert ezsp.decode_get_token_data_response(err_v14_omitted, protocol_version=14) == (0x00000021, b"")

    # decode_get_token_data_response malformed / truncated / length mismatch errors
    for wire, ver, match in (
        ("08 80 01 02 01", 13, "at least 1 byte"),
        ("08 80 01 02 01 00", 13, "missing LVBytes32"),
        ("08 80 01 02 01 00 08 00", 13, "4 bytes"),
        ("08 80 01 02 01 00 08 00 00 00 88 77", 13, "length mismatch"),
        ("08 80 01 02 01 00 01 00 00 00 88 77", 13, "length mismatch"),
        ("08 80 01 02 01 01 02 00", 13, "4 bytes"),
        ("08 80 01 02 01 01 04 00 00 00 aa", 13, "length mismatch"),
        ("08 80 01 02 01 00 00 00", 14, "at least 4 bytes"),
        ("08 80 01 02 01 00 00 00 00", 14, "missing LVBytes32"),
        ("08 80 01 02 01 00 00 00 00 08 00 00 00 88 77", 14, "length mismatch"),
    ):
        bad_frame = ezsp.decode_ezsp_frame(bytes.fromhex(wire), extended=True)
        with pytest.raises(ezsp.EzspFrameError, match=match):
            ezsp.decode_get_token_data_response(bad_frame, protocol_version=ver)

    # decode_set_token_data_response: v13 1B status and v14+ 4B LE sl_status_t
    set_ok_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01 00"), extended=True)
    assert ezsp.decode_set_token_data_response(set_ok_v13, protocol_version=13) == ezsp.EzspStatus.SUCCESS
    set_err_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01 70"), extended=True)
    assert ezsp.decode_set_token_data_response(set_err_v13, protocol_version=13) == 0x70

    set_ok_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01 00 00 00 00"), extended=True)
    assert ezsp.decode_set_token_data_response(set_ok_v14, protocol_version=14) == ezsp.SL_STATUS_OK
    set_err_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01 21 00 00 00"), extended=True)
    assert ezsp.decode_set_token_data_response(set_err_v14, protocol_version=14) == 0x00000021

    for bad_payload in (b"", b"\x00\x00"):
        bad_v13 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01") + bad_payload, extended=True)
        with pytest.raises(ezsp.EzspFrameError, match="1 byte"):
            ezsp.decode_set_token_data_response(bad_v13, protocol_version=13)

    for bad_payload in (b"", b"\x00", b"\x00\x00\x00", b"\x00\x00\x00\x00\x00"):
        bad_v14 = ezsp.decode_ezsp_frame(bytes.fromhex("0a 80 01 03 01") + bad_payload, extended=True)
        with pytest.raises(ezsp.EzspFrameError, match="4 bytes"):
            ezsp.decode_set_token_data_response(bad_v14, protocol_version=14)

    # Wrong frame_id rejection on all token decoders
    invalid_cmd_rsp = ezsp.decode_ezsp_frame(bytes.fromhex("01 80 01 58 00 31"), extended=True)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_get_mfg_token_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_set_mfg_token_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_get_token_data_response(invalid_cmd_rsp)
    with pytest.raises(ezsp.EzspFrameError, match="frame_id 0x0058"):
        ezsp.decode_set_token_data_response(invalid_cmd_rsp)
