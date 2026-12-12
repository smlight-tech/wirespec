# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.ash (Silicon Labs UG101 ASHv2 framing, CRC-16-CCITT, LFSR, stuffing, AshDeframer)."""

from __future__ import annotations

import pytest

from wirespec import ash


def test_ash_constants_and_error_hierarchy() -> None:
    # UG101 §4.2 Table 4.2 — SUB (0x18) and CAN (0x1A) are swapped relative to ASCII.
    assert ash.ASH_FLAG == 0x7E
    assert ash.ASH_ESC == 0x7D
    assert ash.ASH_XON == 0x11
    assert ash.ASH_XOFF == 0x13
    assert ash.ASH_SUB == 0x18
    assert ash.ASH_CAN == 0x1A
    assert ash.ASH_VERSION == 0x02
    assert set(ash.ASH_RESERVED_BYTES) == {0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A}

    assert issubclass(ash.AshError, ValueError)
    assert issubclass(ash.AshFrameError, ash.AshError)
    assert issubclass(ash.AshCrcError, ash.AshFrameError)

    # UG101 §6 Table 6 — Reset and Error codes.
    assert int(ash.AshResetCode.UNKNOWN) == 0x00
    assert int(ash.AshResetCode.EXTERNAL) == 0x01
    assert int(ash.AshResetCode.POWER_ON) == 0x02
    assert int(ash.AshResetCode.WATCHDOG) == 0x03
    assert int(ash.AshResetCode.ASSERT) == 0x06
    assert int(ash.AshResetCode.BOOTLOADER) == 0x09
    assert int(ash.AshResetCode.SOFTWARE) == 0x0B
    assert int(ash.AshResetCode.EXCEEDED_MAX_ACK_TIMEOUT) == 0x51
    assert int(ash.AshResetCode.CHIP_SPECIFIC_BASE) == 0x80


def test_ash_lfsr_randomization_ug101_4_3() -> None:
    # UG101 §4.3: sequence starts {0x42, 0x21, 0xA8, 0x54, 0x2A, ...}
    seq = ash.ash_randomize(bytes(7))
    assert seq == bytes((0x42, 0x21, 0xA8, 0x54, 0x2A, 0x15, 0xB2))

    # Self-inverse over arbitrary payload including all 256 byte values.
    payload = bytes(range(256))
    randomized = ash.ash_randomize(payload)
    assert randomized != payload
    assert ash.ash_randomize(randomized) == payload
    assert ash.ash_randomize(bytearray(b"\x00\x00\x00\x02")) == bytes.fromhex("4221a856")
    assert ash.ash_randomize(memoryview(bytes.fromhex("00800002021130"))) == bytes.fromhex("42a1a856280482")


@pytest.mark.parametrize(
    ("body_hex", "expected_crc"),
    [
        # UG101 §3.1 RST
        ("c0", 0x38BC),
        # UG101 §3.2 RSTACK(2, 2)
        ("c10202", 0x9B7B),
        # ERROR(2, 0x51) — UG101 §3.3 / §6 (note: UG101 §3.3 printed `C2 01 52 FA BD` has a known doc CRC typo)
        ("c20251", 0xA8BD),
        ("c20152", 0xCD8D),
        # UG101 §3.4 DATA(2, 5, 0) unrandomized & randomized
        ("2500000002", 0x1AAD),
        ("254221a856", 0xA609),
        # UG101 §3.4 DATA(5, 3, 0) unrandomized (`63 16`) & randomized (actual CRC-16-CCITT `03 2A`)
        ("5300800002021130", 0x6316),
        ("5342a1a856280482", 0x032A),
        # UG101 §3.5 ACK(1)+ and ACK(6)-
        ("81", 0x6059),
        ("8e", 0x91B6),
        # UG101 §3.6 NAK(6)+ and NAK(5)-
        ("a6", 0x34DC),
        ("ad", 0x85B7),
    ],
)
def test_ash_crc16_ug101_golden_vectors(body_hex: str, expected_crc: int) -> None:
    assert ash.ash_crc16(bytes.fromhex(body_hex)) == expected_crc


def test_ash_byte_stuffing_all_six_reserved_bytes_ug101_4_2() -> None:
    # UG101 §4.2 explicit examples:
    # 7E -> 7D 5E, 11 -> 7D 31, 13 -> 7D 33, 18 -> 7D 38, 1A -> 7D 3A, 7D -> 7D 5D
    raw = bytes((0x00, 0x7E, 0x11, 0x13, 0x18, 0x1A, 0x7D, 0xFF))
    expected_stuffed = bytes.fromhex("007d5e7d317d337d387d3a7d5dff")

    stuffed = ash.ash_stuff(raw)
    assert stuffed == expected_stuffed
    assert ash.ash_unstuff(stuffed) == raw

    with pytest.raises(ash.AshFrameError, match="dangling 0x7D"):
        ash.ash_unstuff(b"\x01\x7d")
    for reserved in sorted(ash.ASH_RESERVED_BYTES):
        with pytest.raises(ash.AshFrameError, match="reserved byte"):
            ash.ash_unstuff(bytes((ash.ASH_ESC, reserved)))
        if reserved != ash.ASH_ESC:
            with pytest.raises(ash.AshFrameError, match="unescaped reserved byte"):
                ash.ash_unstuff(bytes((0x01, reserved, 0x02)))


def test_ash_ug101_golden_wire_frames() -> None:
    # UG101 §3.1 + §4.2: RST preceded by Cancel Byte (0x1A) by default, bare when cancel=False.
    rst_wire = ash.encode_rst()
    assert rst_wire == bytes.fromhex("1ac038bc7e")
    assert ash.encode_rst(cancel=False) == bytes.fromhex("c038bc7e")

    expected_rst = ash.AshFrame(frame_type=ash.AshFrameType.RST, control=0xC0)
    assert ash.decode_ash_frame(rst_wire) == expected_rst
    assert ash.decode_ash_frame(bytes.fromhex("c038bc7e")) == expected_rst
    assert ash.decode_ash_frame(bytes.fromhex("c038bc")) == expected_rst
    assert ash.decode_ash_frame(bytes.fromhex("7ec038bc7e")) == expected_rst

    # UG101 §3.2: RSTACK(2, 0x02) -> C1 02 02 9B 7B 7E
    rstack_wire = ash.encode_rstack(version=2, reset_code=ash.AshResetCode.POWER_ON)
    assert rstack_wire == bytes.fromhex("c102029b7b7e")
    assert ash.decode_ash_frame(rstack_wire) == ash.AshFrame(
        frame_type=ash.AshFrameType.RSTACK,
        control=0xC1,
        data=b"\x02\x02",
    )

    # Default RSTACK(2, 0x0B) with optional leading Cancel Byte
    rstack_sw = ash.encode_rstack(cancel=True)
    assert rstack_sw[0] == ash.ASH_CAN
    assert rstack_sw[-1] == ash.ASH_FLAG
    assert ash.decode_ash_frame(rstack_sw) == ash.AshFrame(
        frame_type=ash.AshFrameType.RSTACK,
        control=0xC1,
        data=bytes((ash.ASH_VERSION, ash.AshResetCode.SOFTWARE)),
    )

    # UG101 §3.3 / §6: ERROR(2, EXCEEDED_MAX_ACK_TIMEOUT=0x51) -> C2 02 51 A8 BD 7E
    err_wire = ash.encode_error(version=ash.ASH_VERSION, error_code=ash.AshResetCode.EXCEEDED_MAX_ACK_TIMEOUT)
    assert err_wire == bytes.fromhex("c20251a8bd7e")
    assert ash.decode_ash_frame(err_wire) == ash.AshFrame(
        frame_type=ash.AshFrameType.ERROR,
        control=0xC2,
        data=b"\x02\x51",
    )

    # UG101 §3.4: DATA(2, 5, 0) EZSP version command 00 00 00 02 -> 25 42 21 A8 56 A6 09 7E
    data_cmd = ash.encode_data(bytes.fromhex("00000002"), frm_num=2, ack_num=5, re_tx=False)
    assert data_cmd == bytes.fromhex("254221a856a6097e")
    assert ash.decode_ash_frame(data_cmd) == ash.AshFrame(
        frame_type=ash.AshFrameType.DATA,
        control=0x25,
        data=bytes.fromhex("00000002"),
        frm_num=2,
        ack_num=5,
        re_tx=False,
        n_rdy=False,
    )

    # UG101 §3.4: DATA(5, 3, 0) EZSP version response 00 80 00 02 02 11 30 (randomized: 42 A1 A8 56 28 04 82, CRC 03 2A)
    data_rsp = ash.encode_data(bytes.fromhex("00800002021130"), frm_num=5, ack_num=3)
    assert data_rsp == bytes.fromhex("5342a1a856280482032a7e")
    assert ash.decode_ash_frame(data_rsp) == ash.AshFrame(
        frame_type=ash.AshFrameType.DATA,
        control=0x53,
        data=bytes.fromhex("00800002021130"),
        frm_num=5,
        ack_num=3,
        re_tx=False,
        n_rdy=False,
    )

    # DATA retransmit flag (re_tx=True)
    data_retx = ash.encode_data(bytes.fromhex("00000002"), frm_num=7, ack_num=4, re_tx=True)
    assert ash.decode_ash_frame(data_retx) == ash.AshFrame(
        frame_type=ash.AshFrameType.DATA,
        control=0x7C,
        data=bytes.fromhex("00000002"),
        frm_num=7,
        ack_num=4,
        re_tx=True,
        n_rdy=False,
    )

    # UG101 §3.5: ACK(1)+ -> 81 60 59 7E, ACK(6)- -> 8E 91 B6 7E
    assert ash.encode_ack(1, n_rdy=False) == bytes.fromhex("8160597e")
    assert ash.decode_ash_frame(bytes.fromhex("8160597e")) == ash.AshFrame(
        frame_type=ash.AshFrameType.ACK,
        control=0x81,
        ack_num=1,
        n_rdy=False,
    )
    assert ash.encode_ack(6, n_rdy=True) == bytes.fromhex("8e91b67e")
    assert ash.decode_ash_frame(bytes.fromhex("8e91b67e")) == ash.AshFrame(
        frame_type=ash.AshFrameType.ACK,
        control=0x8E,
        ack_num=6,
        n_rdy=True,
    )

    # UG101 §3.6: NAK(6)+ -> A6 34 DC 7E, NAK(5)- -> AD 85 B7 7E
    assert ash.encode_nak(6, n_rdy=False) == bytes.fromhex("a634dc7e")
    assert ash.decode_ash_frame(bytes.fromhex("a634dc7e")) == ash.AshFrame(
        frame_type=ash.AshFrameType.NAK,
        control=0xA6,
        ack_num=6,
        n_rdy=False,
    )
    assert ash.encode_nak(5, n_rdy=True) == bytes.fromhex("ad85b77e")
    assert ash.decode_ash_frame(bytes.fromhex("ad85b77e")) == ash.AshFrame(
        frame_type=ash.AshFrameType.NAK,
        control=0xAD,
        ack_num=5,
        n_rdy=True,
    )

    # UG101 §2.1: reserved bit 4 (0x10) in ACK/NAK may be 0 or 1 on the wire.
    for ctrl, ftype in ((0x91, ash.AshFrameType.ACK), (0xB9, ash.AshFrameType.NAK)):
        crc = ash.ash_crc16(bytes((ctrl,)))
        wire = ash.ash_stuff(bytes((ctrl, (crc >> 8) & 0xFF, crc & 0xFF))) + bytes((ash.ASH_FLAG,))
        decoded = ash.decode_ash_frame(wire)
        assert decoded.frame_type is ftype
        assert decoded.control == ctrl
        assert decoded.ack_num == (ctrl & 0x07)
        assert decoded.n_rdy is bool(ctrl & 0x08)


def test_ash_stuffing_in_control_payload_and_crc() -> None:
    # Control byte 0x11 = DATA(frm_num=1, ack_num=1, re_tx=False) is ASH_XON -> must be stuffed as 7D 31!
    # Also craft a payload whose randomized bytes hit all 6 reserved bytes.
    target_randomized = bytes((0x7E, 0x7D, 0x11, 0x13, 0x18, 0x1A))
    ezsp_payload = ash.ash_randomize(target_randomized)
    wire = ash.encode_data(ezsp_payload, frm_num=1, ack_num=1)

    assert wire.startswith(b"\x7d\x31")
    assert b"\x7d\x5e\x7d\x5d\x7d\x31\x7d\x33\x7d\x38\x7d\x3a" in wire
    assert wire[-1] == ash.ASH_FLAG
    # No unescaped reserved bytes anywhere in body.
    assert not any(b in ash.ASH_RESERVED_BYTES for b in wire[:-1] if b != ash.ASH_ESC)

    decoded = ash.decode_ash_frame(wire)
    assert decoded.frame_type is ash.AshFrameType.DATA
    assert decoded.control == 0x11
    assert decoded.frm_num == 1
    assert decoded.ack_num == 1
    assert decoded.data == ezsp_payload

    # Also verify a frame whose CRC-16 contains a reserved byte (RSTACK(2, 0x0B) -> CRC has 0x1A or similar;
    # find an exact ERROR frame whose CRC contains a reserved byte).
    found_reserved_crc = False
    for code in range(256):
        crc = ash.ash_crc16(bytes((ash.AshFrameType.ERROR, ash.ASH_VERSION, code)))
        hi, lo = (crc >> 8) & 0xFF, crc & 0xFF
        if hi in ash.ASH_RESERVED_BYTES or lo in ash.ASH_RESERVED_BYTES:
            err_wire = ash.encode_error(version=ash.ASH_VERSION, error_code=code)
            assert ash.ASH_ESC in err_wire[:-1]
            decoded_err = ash.decode_ash_frame(err_wire)
            assert decoded_err.data == bytes((ash.ASH_VERSION, code))
            found_reserved_crc = True
            break
    assert found_reserved_crc


def test_ash_validation_and_bad_crc_rejection() -> None:
    # Bad CRC raises AshCrcError (subclass of AshFrameError).
    bad_rst = bytearray(bytes.fromhex("c038bc7e"))
    bad_rst[1] ^= 0x01
    with pytest.raises(ash.AshCrcError, match="CRC-16 mismatch"):
        ash.decode_ash_frame(bad_rst)

    # Empty / too short / oversized frames.
    with pytest.raises(ash.AshFrameError, match="empty ASH frame"):
        ash.decode_ash_frame(b"")
    with pytest.raises(ash.AshFrameError, match="empty ASH frame"):
        ash.decode_ash_frame(b"\x7e\x7e")
    with pytest.raises(ash.AshFrameError, match="too short"):
        ash.decode_ash_frame(b"\xc0\x38\x7e")

    oversized_body = bytes((0x00,)) + (b"\x55" * (ash.ASH_MAX_DATA_LEN + 1))
    oversized_crc = ash.ash_crc16(oversized_body)
    oversized_wire = ash.ash_stuff(oversized_body + oversized_crc.to_bytes(2, "big")) + b"\x7e"
    with pytest.raises(ash.AshFrameError, match="exceeds maximum"):
        ash.decode_ash_frame(oversized_wire)

    # Reserved/undefined control byte 0xC3..0xFF with valid CRC.
    for bad_ctrl in (0xC3, 0xD0, 0xFE, 0xFF):
        body = bytes((bad_ctrl,))
        wire = ash.ash_stuff(body + ash.ash_crc16(body).to_bytes(2, "big")) + b"\x7e"
        with pytest.raises(ash.AshFrameError, match="invalid ASH control byte"):
            ash.decode_ash_frame(wire)

    # Wrong data field lengths with valid CRC.
    for ctrl, payload, msg in (
        (ash.AshFrameType.RST, b"\x00", "RST frame must have empty"),
        (ash.AshFrameType.ACK, b"\x00", "ACK frame must have empty"),
        (ash.AshFrameType.NAK, b"\x00", "NAK frame must have empty"),
        (ash.AshFrameType.RSTACK, b"\x02", "RSTACK frame must have 2-byte"),
        (ash.AshFrameType.ERROR, b"\x02\x01\x00", "ERROR frame must have 2-byte"),
        (0x00, b"\x01\x02", "DATA payload length"),
    ):
        body = bytes((ctrl,)) + payload
        wire = ash.ash_stuff(body + ash.ash_crc16(body).to_bytes(2, "big")) + b"\x7e"
        with pytest.raises(ash.AshFrameError, match=msg):
            ash.decode_ash_frame(wire)

    # Encoder parameter validation.
    with pytest.raises(ash.AshFrameError, match="out of range"):
        ash.encode_data(b"\x01\x02")
    with pytest.raises(ash.AshFrameError, match="out of range"):
        ash.encode_data(b"\x00" * (ash.ASH_MAX_DATA_LEN + 1))
    with pytest.raises(ash.AshFrameError, match="out of range"):
        ash.encode_data(b"\x00\x00\x00", frm_num=8)
    with pytest.raises(ash.AshFrameError, match="out of range"):
        ash.encode_data(b"\x00\x00\x00", ack_num=-1)
    with pytest.raises(ash.AshFrameError, match="bool"):
        ash.encode_ack(True)
    with pytest.raises(ash.AshFrameError, match="bool"):
        ash.encode_nak(False)
    with pytest.raises(ash.AshFrameError, match="bool"):
        ash.encode_rstack(version=True)
    with pytest.raises(ash.AshFrameError, match="out of range"):
        ash.encode_error(error_code=256)


def test_ash_deframer_streaming_can_sub_flow_control_and_resync() -> None:
    rst = ash.encode_rst()
    rstack = ash.encode_rstack(version=2, reset_code=ash.AshResetCode.POWER_ON)
    data = ash.encode_data(bytes.fromhex("00000002"), frm_num=2, ack_num=5)
    ack = ash.encode_ack(1)
    nak = ash.encode_nak(5, n_rdy=True)

    # 1. Byte-by-byte streaming across consecutive frames with extra flags and wake bytes.
    deframer = ash.AshDeframer()
    stream = b"\x7e\x7e\xff" + rst + b"\xff" + rstack + data + b"\x7e" + ack + nak
    decoded: list[ash.AshFrame] = []
    for byte in stream:
        decoded.extend(deframer.feed(bytes((byte,))))

    assert len(decoded) == 5
    assert [f.frame_type for f in decoded] == [
        ash.AshFrameType.RST,
        ash.AshFrameType.RSTACK,
        ash.AshFrameType.DATA,
        ash.AshFrameType.ACK,
        ash.AshFrameType.NAK,
    ]
    assert decoded[2].data == bytes.fromhex("00000002")
    assert deframer.dropped_frames == 0

    # 2. CAN (0x1A) discards current partial frame immediately; following frame succeeds.
    partial_plus_can = b"\x25\x42\x21" + bytes((ash.ASH_CAN,)) + rstack
    assert deframer.feed(partial_plus_can) == [ash.decode_ash_frame(rstack)]
    assert deframer.dropped_frames == 1

    # 3. SUB (0x18) discards current partial frame AND all bytes until next FLAG (0x7E).
    sub_corrupted = b"\x25\x42" + bytes((ash.ASH_SUB,)) + b"\xc0\x38\xbc\x7e" + ack
    assert deframer.feed(sub_corrupted) == [ash.decode_ash_frame(ack)]
    assert deframer.dropped_frames == 2

    # 4. Startup noise with SUB (0x18) followed by CAN (0x1A) + RST recovers cleanly.
    noise_then_rst = b"\xaa\x18\xbb\xcc" + rst
    assert deframer.feed(noise_then_rst) == [ash.decode_ash_frame(rst)]
    assert deframer.dropped_frames == 3

    # 5. XON (0x11) / XOFF (0x13) ignored anywhere in stream, including mid-escape.
    stuffed_data = ash.encode_data(ash.ash_randomize(b"\x7e\x7d\x11"), frm_num=0, ack_num=0)
    esc_idx = stuffed_data.index(ash.ASH_ESC)
    with_fc = stuffed_data[: esc_idx + 1] + bytes((ash.ASH_XON, ash.ASH_XOFF)) + stuffed_data[esc_idx + 1 :]
    assert deframer.feed(with_fc) == [ash.decode_ash_frame(stuffed_data)]
    assert deframer.dropped_frames == 3

    # 6. Bad CRC, dangling 0x7D, and oversized frames are dropped; buffer stays bounded.
    bad_crc = bytes.fromhex("c038bd7e")
    dangling_esc = bytes.fromhex("c038bc7d7e")
    oversized = (b"\x41" * (ash.ASH_MAX_FRAME_BODY_LEN + 20)) + b"\x7e"
    assert deframer.feed(bad_crc + dangling_esc + oversized + ack) == [ash.decode_ash_frame(ack)]
    assert deframer.dropped_frames == 6

    # 7. Double-escape 0x7D 0x7D followed by 0x5E: first 0x7D has no effect (UG101 §4.2), second escapes 0x5E -> 0x7E.
    # Build DATA frame containing 0x7E in randomized payload and inject an extra 0x7D right before 0x7D 0x5E.
    pos_7d5e = stuffed_data.index(b"\x7d\x5e")
    double_esc = stuffed_data[:pos_7d5e] + bytes((ash.ASH_ESC,)) + stuffed_data[pos_7d5e:]
    assert deframer.feed(double_esc) == [ash.decode_ash_frame(stuffed_data)]
    assert deframer.dropped_frames == 6

    # 8. reset() clears buffered state and dropped_frames counter.
    assert deframer.feed(b"\x25\x42") == []
    deframer.reset()
    assert deframer.dropped_frames == 0
    assert deframer.feed(ack) == [ash.decode_ash_frame(ack)]
