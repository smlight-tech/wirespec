# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.spinel (HDLC-Lite framing, Kermit CRC-16, Spinel varints & commands)."""

from __future__ import annotations

import pytest

import wirespec
from wirespec import spinel


@pytest.mark.parametrize(
    ("value", "encoded_hex"),
    [
        # OpenThread Spinel draft §B.1 Table B.1 test vectors
        (0, "00"),
        (1, "01"),
        (127, "7f"),
        (128, "8001"),
        (129, "8101"),
        (1_337, "b90a"),
        (16_383, "ff7f"),
        (16_384, "808001"),
        (16_385, "818001"),
        (2_097_151, "ffff7f"),
        # ZeroStack vendor property IDs
        (0x3C20, "a078"),
        (0x3C80, "8079"),
        (0x3C81, "8179"),
        (0x3C82, "8279"),
    ],
)
def test_spinel_packed_uint_golden_vectors(value: int, encoded_hex: str) -> None:
    expected = bytes.fromhex(encoded_hex)
    assert spinel.encode_spinel_uint(value) == expected

    decoded, next_off = spinel.decode_spinel_uint(expected + b"\xaa\xbb")
    assert decoded == value
    assert next_off == len(expected)


def test_spinel_packed_uint_rejects_overlong_overflow_and_eof() -> None:
    assert wirespec.spinel is spinel

    for bad in (b"\x80\x00", b"\x81\x00", b"\x80\x80\x00"):
        with pytest.raises(spinel.SpinelFrameError, match="overlong"):
            spinel.decode_spinel_uint(bad)

    with pytest.raises(spinel.SpinelFrameError, match="3-byte maximum"):
        spinel.decode_spinel_uint(b"\x80\x80\x80\x01")
    with pytest.raises(spinel.SpinelFrameError, match="3-byte maximum"):
        spinel.decode_spinel_uint(b"\x80\x80\x80")

    for eof in (b"", b"\x80", b"\x80\x80"):
        with pytest.raises(spinel.SpinelFrameError, match="unexpected EOF"):
            spinel.decode_spinel_uint(eof)

    with pytest.raises(spinel.SpinelFrameError, match="out of range"):
        spinel.encode_spinel_uint(spinel.SPINEL_MAX_PACKED_UINT + 1)
    with pytest.raises(spinel.SpinelFrameError, match="out of range"):
        spinel.encode_spinel_uint(-1)
    with pytest.raises(spinel.SpinelFrameError, match="bool"):
        spinel.encode_spinel_uint(True)
    with pytest.raises(spinel.SpinelFrameError, match="bool"):
        spinel.decode_spinel_uint(b"\x01", offset=True)


def test_hdlc_lite_golden_vectors_escapes_and_flow_control() -> None:
    # Golden vector 1: payload 80 01 -> 7e 80 01 02 92 7e
    gv1 = spinel.encode_hdlc_frame(b"\x80\x01")
    assert gv1 == bytes.fromhex("7e800102927e")
    assert spinel.decode_hdlc_frame(gv1) == b"\x80\x01"

    # Golden vector 4a: payload 7e 7d 12 34 -> 7e 7d5e 7d5d 12 34 7dd8 a6 7e (fcs 0xf8 0xa6)
    gv4a = spinel.encode_hdlc_frame(b"\x7e\x7d\x12\x34")
    assert gv4a == bytes.fromhex("7e7d5e7d5d12347dd8a67e")
    assert spinel.decode_hdlc_frame(gv4a) == b"\x7e\x7d\x12\x34"

    # Decoder also accepts unescaped 0xF8 from peers that do not escape vendor-specific byte
    assert spinel.decode_hdlc_frame(bytes.fromhex("7e7d5e7d5d1234f8a67e")) == b"\x7e\x7d\x12\x34"

    # Round-trip every HDLC-Lite escaped octet (Table A.1.2)
    specials = bytes(
        (
            0x81,
            spinel.HDLC_FLAG,
            spinel.HDLC_ESCAPE,
            spinel.HDLC_XON,
            spinel.HDLC_XOFF,
            spinel.HDLC_VENDOR_SPEC,
            0x42,
        )
    )
    wire = spinel.encode_hdlc_frame(specials)
    assert b"\x7d\x5e\x7d\x5d\x7d\x31\x7d\x33\x7d\xd8" in wire
    assert spinel.decode_hdlc_frame(wire) == specials

    with pytest.raises(spinel.HdlcFrameError, match="bool"):
        spinel.hdlc_crc16(b"\x80\x01", init=True)

    # Raw XON/XOFF injected anywhere (including inside a 0x7D escape sequence) is stripped
    payload_with_flag = bytes((0x81, 0x06, 0x00, spinel.HDLC_FLAG))
    encoded = spinel.encode_hdlc_frame(payload_with_flag)
    esc_pos = encoded.index(spinel.HDLC_ESCAPE)
    with_flow_control = encoded[: esc_pos + 1] + bytes((spinel.HDLC_XON, spinel.HDLC_XOFF)) + encoded[esc_pos + 1 :]
    assert spinel.decode_hdlc_frame(with_flow_control) == payload_with_flag

    # HdlcDeframer.feed() also strips mid-escape XON (0x7D 0x11 0x5E) / XOFF (0x7D 0x13 0x5E)
    xon_mid_escape = encoded[: esc_pos + 1] + bytes((spinel.HDLC_XON,)) + encoded[esc_pos + 1 :]
    xoff_mid_escape = encoded[: esc_pos + 1] + bytes((spinel.HDLC_XOFF,)) + encoded[esc_pos + 1 :]
    assert b"\x7d\x11\x5e" in xon_mid_escape
    assert b"\x7d\x13\x5e" in xoff_mid_escape
    fc_deframer = spinel.HdlcDeframer()
    assert fc_deframer.feed(xon_mid_escape) == [payload_with_flag]
    assert fc_deframer.feed(xoff_mid_escape) == [payload_with_flag]
    assert fc_deframer.dropped_frames == 0


def test_hdlc_lite_deframer_errors_overflow_and_resync() -> None:
    deframer = spinel.HdlcDeframer()
    assert deframer.feed(b"\x11\x13\x7e\x7e\x7e") == []
    assert deframer.dropped_frames == 0

    # Dangling escape at closing 0x7E
    assert deframer.feed(bytes.fromhex("7e80017d7e")) == []
    assert deframer.dropped_frames == 1

    # Short frame (< 3 bytes) and bad CRC
    assert deframer.feed(bytes.fromhex("7e80017e")) == []
    assert deframer.dropped_frames == 2

    corrupted = bytearray(bytes.fromhex("7e800102927e"))
    corrupted[2] ^= 0x01
    assert deframer.feed(bytes(corrupted)) == []
    assert deframer.dropped_frames == 3

    # Oversized frame > HDLC_MAX_FRAME_SIZE is dropped and recovers on next valid frame
    oversized = b"\x7e" + (b"\x41" * (spinel.HDLC_MAX_FRAME_SIZE + 5)) + b"\x7e"
    valid_after = spinel.encode_hdlc_frame(b"\x80\x01")
    out: list[bytes] = []
    for byte in oversized + valid_after:
        out.extend(deframer.feed(bytes((byte,))))
    assert out == [b"\x80\x01"]
    assert deframer.dropped_frames == 4

    # Malformed double-escape 0x7D 0x7D aborts frame cleanly and recovers on next valid frame
    assert deframer.feed(bytes.fromhex("7e807d7d0102927e") + valid_after) == [b"\x80\x01"]
    assert deframer.dropped_frames == 5

    # Shared single inter-frame 0x7E flag: 7E <aborted> 7E <good> 7E and 7E <bad_crc> 7E <good> 7E
    assert deframer.feed(bytes.fromhex("7e807d7d0102927e") + valid_after[1:]) == [b"\x80\x01"]
    assert deframer.dropped_frames == 6
    assert deframer.feed(bytes(corrupted) + valid_after[1:]) == [b"\x80\x01"]
    assert deframer.dropped_frames == 7

    deframer.reset()
    assert deframer.dropped_frames == 0

    with pytest.raises(spinel.HdlcFrameError, match="empty"):
        spinel.encode_hdlc_frame(b"")
    with pytest.raises(spinel.HdlcFrameError, match="too large"):
        spinel.encode_hdlc_frame(b"\x00" * (spinel.HDLC_MAX_PAYLOAD_SIZE + 1))
    with pytest.raises(spinel.HdlcFrameError, match="begin with 0x7E"):
        spinel.decode_hdlc_frame(b"\x80\x01\x02\x92\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="missing closing"):
        spinel.decode_hdlc_frame(b"\x7e\x80\x01")
    with pytest.raises(spinel.HdlcFrameError, match="trailing bytes"):
        spinel.decode_hdlc_frame(b"\x7e\x80\x01\x02\x92\x7e\x00")
    with pytest.raises(spinel.HdlcFrameError, match="dangling 0x7D"):
        spinel.decode_hdlc_frame(b"\x7e\x80\x01\x7d\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="malformed escaped 0x7D"):
        spinel.decode_hdlc_frame(bytes.fromhex("7e807d7d0102927e"))
    with pytest.raises(spinel.HdlcFrameError, match="empty"):
        spinel.decode_hdlc_frame(b"\x7e\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="too short"):
        spinel.decode_hdlc_frame(b"\x7e\x80\x01\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="exceeds"):
        spinel.decode_hdlc_frame(b"\x7e" + (b"\x41" * (spinel.HDLC_MAX_FRAME_SIZE + 1)) + b"\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="CRC-16 mismatch"):
        spinel.decode_hdlc_frame(bytes(corrupted))

    # Spinel §A.1.2: consecutive leading/trailing 0x7E flags are legal
    assert spinel.decode_hdlc_frame(bytes.fromhex("7e7e800102927e7e")) == b"\x80\x01"
    with pytest.raises(spinel.HdlcFrameError, match="empty"):
        spinel.decode_hdlc_frame(b"\x7e\x7e\x7e")
    with pytest.raises(spinel.HdlcFrameError, match="trailing bytes"):
        spinel.decode_hdlc_frame(bytes.fromhex("7e800102927e7e00"))


def test_spinel_frame_and_core_property_codecs() -> None:
    noop = spinel.encode_spinel_frame(spinel.SpinelCommand.NOOP, tid=0, nli=0)
    assert noop == b"\x80\x00"
    assert spinel.decode_spinel_frame(noop) == spinel.SpinelFrame(
        nli=0,
        tid=0,
        command=spinel.SpinelCommand.NOOP,
        prop=None,
        value=b"",
    )

    get_proto = spinel.encode_prop_get(spinel.SpinelProperty.PROTOCOL_VERSION, tid=3, nli=2)
    decoded_get = spinel.decode_spinel_hdlc(get_proto)
    assert decoded_get == spinel.SpinelFrame(
        nli=2,
        tid=3,
        command=spinel.SpinelCommand.PROP_VALUE_GET,
        prop=spinel.SpinelProperty.PROTOCOL_VERSION,
        value=b"",
    )

    set_wire = spinel.encode_prop_set(
        spinel.SpinelProperty.VENDOR_RUNTIME_SELECT,
        b"\x01SLZB-06M",
        tid=4,
        nli=1,
    )
    assert spinel.decode_spinel_hdlc(set_wire) == spinel.SpinelFrame(
        nli=1,
        tid=4,
        command=spinel.SpinelCommand.PROP_VALUE_SET,
        prop=spinel.SpinelProperty.VENDOR_RUNTIME_SELECT,
        value=b"\x01SLZB-06M",
    )

    proto_rsp_wire = spinel.encode_spinel_hdlc(
        spinel.SpinelCommand.PROP_VALUE_IS,
        tid=3,
        nli=2,
        prop=spinel.SpinelProperty.PROTOCOL_VERSION,
        value=b"\x04\x03",
    )
    assert spinel.decode_protocol_version(spinel.decode_spinel_hdlc(proto_rsp_wire)) == (4, 3)

    status_wire = spinel.encode_spinel_hdlc(
        spinel.SpinelCommand.PROP_VALUE_IS,
        tid=0,
        prop=spinel.SpinelProperty.LAST_STATUS,
        value=spinel.encode_spinel_uint(spinel.SpinelStatus.RESET_SOFTWARE),
    )
    assert spinel.decode_last_status(spinel.decode_spinel_hdlc(status_wire)) == spinel.SpinelStatus.RESET_SOFTWARE

    with pytest.raises(spinel.SpinelFrameError, match="empty Spinel frame"):
        spinel.decode_spinel_frame(b"")
    with pytest.raises(spinel.SpinelFrameError, match="header byte"):
        spinel.decode_spinel_frame(b"\x00\x00")
    with pytest.raises(spinel.SpinelFrameError, match="requires a property"):
        spinel.encode_spinel_frame(spinel.SpinelCommand.PROP_VALUE_GET)
    with pytest.raises(spinel.SpinelFrameError, match="does not take a property"):
        spinel.encode_spinel_frame(spinel.SpinelCommand.RESET, prop=1)
    with pytest.raises(spinel.SpinelFrameError, match="LAST_STATUS"):
        spinel.decode_last_status(
            spinel.SpinelFrame(nli=0, tid=1, command=spinel.SpinelCommand.PROP_VALUE_IS, prop=1, value=b"\x00")
        )
    with pytest.raises(spinel.SpinelFrameError, match="trailing bytes"):
        spinel.decode_last_status(
            spinel.SpinelFrame(nli=0, tid=1, command=spinel.SpinelCommand.PROP_VALUE_IS, prop=0, value=b"\x00\xff")
        )
    with pytest.raises(spinel.SpinelFrameError, match="PROTOCOL_VERSION"):
        spinel.decode_protocol_version(
            spinel.SpinelFrame(nli=0, tid=1, command=spinel.SpinelCommand.PROP_VALUE_IS, prop=0, value=b"\x04\x03")
        )
    with pytest.raises(spinel.SpinelFrameError, match="trailing bytes"):
        spinel.decode_protocol_version(
            spinel.SpinelFrame(nli=0, tid=1, command=spinel.SpinelCommand.PROP_VALUE_IS, prop=1, value=b"\x04\x03\x00")
        )


def test_spinel_frame_ergonomic_methods() -> None:
    get_frame = spinel.SpinelFrame.prop_get(spinel.SpinelProperty.PROTOCOL_VERSION, tid=3, nli=2)
    assert get_frame == spinel.SpinelFrame(
        nli=2,
        tid=3,
        command=spinel.SpinelCommand.PROP_VALUE_GET,
        prop=spinel.SpinelProperty.PROTOCOL_VERSION,
        value=b"",
    )
    # Header 0x80 | (2 << 4) | 3 = 0xA3, cmd=0x02 (GET), prop=0x01 (PROTOCOL_VERSION)
    assert get_frame.to_bytes() == bytes.fromhex("a30201")
    get_hdlc = get_frame.to_hdlc()
    assert get_hdlc[0] == spinel.HDLC_FLAG
    assert get_hdlc[-1] == spinel.HDLC_FLAG
    assert spinel.decode_hdlc_frame(get_hdlc) == bytes.fromhex("a30201")
    assert spinel.SpinelFrame.from_hdlc(bytearray(get_hdlc)) == get_frame
    assert spinel.SpinelFrame.from_bytes(memoryview(bytes.fromhex("a30201"))) == get_frame

    set_frame = spinel.SpinelFrame.prop_set(
        spinel.SpinelProperty.VENDOR_RUNTIME_SELECT,
        bytearray(b"\x01SLZB-06M"),
        tid=4,
        nli=1,
    )
    assert isinstance(set_frame.value, bytes)
    # Header 0x80 | (1 << 4) | 4 = 0x94, cmd=0x03 (SET), prop=0x3C80 (80 79), value=01 "SLZB-06M"
    expected_set_raw = bytes.fromhex("9403807901") + b"SLZB-06M"
    assert set_frame.to_bytes() == expected_set_raw
    set_hdlc = set_frame.to_hdlc()
    assert spinel.decode_hdlc_frame(set_hdlc) == expected_set_raw
    assert spinel.SpinelFrame.from_hdlc(set_hdlc) == set_frame

    with pytest.raises(spinel.SpinelFrameError, match="bool"):
        spinel.SpinelFrame.prop_get(spinel.SpinelProperty.PROTOCOL_VERSION, tid=True)
    with pytest.raises(spinel.SpinelFrameError, match="out of range"):
        spinel.SpinelFrame.prop_set(spinel.SpinelProperty.VENDOR_RUNTIME_SELECT, nli=4)
    with pytest.raises(spinel.SpinelFrameError, match="out of range"):
        spinel.SpinelFrame.prop_set(-1)


def test_spinel_reset_encoder_and_ncp_version_decoder() -> None:
    assert spinel.SpinelResetType.PLATFORM.value == 0x01
    assert spinel.SpinelResetType.STACK.value == 0x02
    assert spinel.SpinelResetType.BOOTLOADER.value == 0x03

    # Default reset (empty payload): header=0x80, cmd=0x01 -> golden vector 7e 80 01 02 92 7e
    default_rst = spinel.encode_reset()
    assert default_rst == bytes.fromhex("7e800102927e")
    decoded_default = spinel.decode_spinel_hdlc(default_rst)
    assert decoded_default == spinel.SpinelFrame(
        nli=0,
        tid=0,
        command=spinel.SpinelCommand.RESET,
        prop=None,
        value=b"",
    )

    # Bootloader reset (SPINEL_RESET_BOOTLOADER = 0x03): header=0x80, cmd=0x01, type=0x03
    btl_rst = spinel.encode_reset(spinel.SpinelResetType.BOOTLOADER)
    assert spinel.decode_hdlc_frame(btl_rst) == bytes.fromhex("800103")
    decoded_btl = spinel.decode_spinel_hdlc(btl_rst)
    assert decoded_btl == spinel.SpinelFrame(
        nli=0,
        tid=0,
        command=spinel.SpinelCommand.RESET,
        prop=None,
        value=b"\x03",
    )

    with pytest.raises(spinel.SpinelFrameError, match="bool"):
        spinel.encode_reset(True)
    with pytest.raises(spinel.SpinelFrameError, match="out of range"):
        spinel.encode_reset(0x100)

    # C-string NCP_VERSION: stops at first NUL, ignoring trailing garbage bytes (even invalid UTF-8)
    assert spinel.decode_ncp_version(b"OPENTHREAD/1.4.0\x00trailing\xff\xfe") == "OPENTHREAD/1.4.0"
    assert spinel.decode_ncp_version(b"OPENTHREAD/1.4.0") == "OPENTHREAD/1.4.0"
    assert spinel.decode_ncp_version(b"\x00ignored") == ""

    ncp_frame = spinel.SpinelFrame(
        nli=0,
        tid=1,
        command=spinel.SpinelCommand.PROP_VALUE_IS,
        prop=spinel.SpinelProperty.NCP_VERSION,
        value=b"SL-OPENTHREAD/2.5.0\x00\xde\xad",
    )
    assert spinel.decode_ncp_version(ncp_frame) == "SL-OPENTHREAD/2.5.0"

    wrong_prop = spinel.SpinelFrame(
        nli=0,
        tid=1,
        command=spinel.SpinelCommand.PROP_VALUE_IS,
        prop=spinel.SpinelProperty.PROTOCOL_VERSION,
        value=b"\x04\x03",
    )
    with pytest.raises(spinel.SpinelFrameError, match="NCP_VERSION"):
        spinel.decode_ncp_version(wrong_prop)

    with pytest.raises(spinel.SpinelFrameError, match="UTF-8"):
        spinel.decode_ncp_version(b"\xff\xfe\x00")
