# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.mt (TI Z-Stack MT framing, SYS codecs, MtDeframer)."""

from __future__ import annotations

import pytest

import wirespec
from wirespec import mt


def test_mt_golden_frames_and_cmd0_helpers() -> None:
    assert wirespec.mt is mt
    assert mt.MT_SOF == 0xFE
    assert mt.MT_DATA_MAX == 250
    assert mt.MT_FRAME_MAX == 255

    assert mt.mt_cmd0(mt.MtType.SREQ, mt.MtSubsystem.SYS) == 0x21
    assert mt.mt_cmd0(mt.MtType.AREQ, mt.MtSubsystem.SYS) == 0x41
    assert mt.mt_cmd0(mt.MtType.SRSP, mt.MtSubsystem.SYS) == 0x61
    assert mt.mt_cmd0(mt.MtType.SRSP, mt.MtSubsystem.RES0) == 0x60

    # SYS_PING SREQ: FE 00 21 01 20
    ping_req = mt.encode_sys_ping()
    assert ping_req == bytes.fromhex("fe00210120")

    frame, consumed = mt.decode_mt_frame(ping_req)
    assert consumed == 5
    assert frame == mt.MtFrame(cmd0=0x21, cmd1=0x01, payload=b"")
    assert frame.frame_type == mt.MtType.SREQ
    assert frame.subsystem == mt.MtSubsystem.SYS

    # ZNP SYS_PING SRSP: caps = 0x2459 (little-endian 59 24), FCS = 1F
    znp_ping_rsp = bytes.fromhex("fe02610159241f")
    znp_frame, consumed = mt.decode_mt_frame(znp_ping_rsp)
    assert consumed == 7
    caps = mt.decode_sys_ping_srsp(znp_frame)
    assert caps == 0x2459
    assert caps & mt.MtCap.SYS
    assert caps & mt.MtCap.ZS

    # ZR SYS_PING SRSP: caps = 0x2001 (01 20), FCS = 43
    zr_ping_rsp = bytes.fromhex("fe026101012043")
    zr_frame, consumed = mt.decode_mt_frame(zr_ping_rsp)
    assert consumed == 7
    assert mt.decode_sys_ping_srsp(zr_frame) == 0x2001


def test_mt_reset_and_rpc_error_codecs() -> None:
    hard_reset = mt.encode_sys_reset_req(0)
    assert hard_reset == bytes.fromhex("fe0141000040")
    soft_reset = mt.encode_sys_reset_req(1)
    assert soft_reset == bytes.fromhex("fe0141000141")

    with pytest.raises(mt.MtFrameError, match="0 or 1"):
        mt.encode_sys_reset_req(2)
    with pytest.raises(mt.MtFrameError, match="0 or 1"):
        mt.encode_sys_reset_req(True)

    reset_ind_wire = mt.encode_mt_frame(0x41, mt.MtSysCommand.RESET_IND, bytes((0x01, 0x02, 0x01, 0x02, 0x07, 0x02)))
    reset_frame, _ = mt.decode_mt_frame(reset_ind_wire)
    reset_ind = mt.decode_sys_reset_ind(reset_frame)
    assert reset_ind == mt.MtResetInd(
        reason=1,
        transport_rev=2,
        product_id=1,
        major_rel=2,
        minor_rel=7,
        maint_rel=2,
    )

    rpc_err_wire = mt.encode_mt_frame(0x60, 0x00, bytes((mt.MtRpcErrorCode.COMMAND_ID, 0x21, 0x73)))
    rpc_frame, _ = mt.decode_mt_frame(rpc_err_wire)
    assert mt.is_rpc_error(rpc_frame)
    assert mt.decode_rpc_error(rpc_frame) == mt.MtRpcError(
        error_code=mt.MtRpcErrorCode.COMMAND_ID,
        req_cmd0=0x21,
        req_cmd1=0x73,
    )

    assert not mt.is_rpc_error(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x01\x00"))
    with pytest.raises(mt.MtFrameError, match="RPC error"):
        mt.decode_rpc_error(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x01\x00"))


def test_mt_encode_decode_validation_and_bounds() -> None:
    max_wire = mt.encode_mt_frame(0x21, 0x02, b"\xaa" * mt.MT_DATA_MAX)
    assert len(max_wire) == mt.MT_FRAME_MAX
    decoded, consumed = mt.decode_mt_frame(memoryview(max_wire))
    assert consumed == mt.MT_FRAME_MAX
    assert decoded.payload == b"\xaa" * mt.MT_DATA_MAX

    with pytest.raises(mt.MtFrameError, match="too large"):
        mt.encode_mt_frame(0x21, 0x02, b"\xaa" * (mt.MT_DATA_MAX + 1))

    with pytest.raises(mt.MtFrameError, match="bool"):
        mt.encode_mt_frame(True, 0x01)
    with pytest.raises(mt.MtFrameError, match="bool"):
        mt.encode_mt_frame(0x21, False)
    with pytest.raises(mt.MtFrameError, match="bool"):
        mt.mt_cmd0(True, 1)
    with pytest.raises(mt.MtFrameError, match="bool"):
        mt.mt_cmd0(mt.MtType.SREQ, False)
    with pytest.raises(mt.MtFrameError, match="frame_type"):
        mt.mt_cmd0(0x80, 1)
    with pytest.raises(mt.MtFrameError, match="subsystem"):
        mt.mt_cmd0(mt.MtType.SREQ, 32)
    with pytest.raises(mt.MtFrameError, match="uint8"):
        mt.encode_mt_frame(0x100, 0)

    with pytest.raises(mt.MtFrameError, match="at least 5 bytes"):
        mt.decode_mt_frame(b"\xfe\x00\x21\x01")
    with pytest.raises(mt.MtFrameError, match="SOF"):
        mt.decode_mt_frame(b"\x00\x00\x21\x01\x20")
    with pytest.raises(mt.MtFrameError, match="exceeds maximum"):
        mt.decode_mt_frame(b"\xfe\xfb\x21\x01\x00")
    with pytest.raises(mt.MtFrameError, match="need 7 bytes"):
        mt.decode_mt_frame(b"\xfe\x02\x61\x01\x59\x24")
    with pytest.raises(mt.MtFrameError, match="FCS mismatch"):
        mt.decode_mt_frame(b"\xfe\x02\x61\x01\x59\x24\x00")

    for reserved_cmd0 in (0x81, 0xA1, 0xC1, 0xE1):
        with pytest.raises(mt.MtFrameError, match="reserved MT RPC type"):
            mt.encode_mt_frame(reserved_cmd0, 0x01)
        body = bytes((0x00, reserved_cmd0, 0x01))
        reserved_wire = bytes((mt.MT_SOF,)) + body + bytes((mt.mt_fcs(body),))
        with pytest.raises(mt.MtFrameError, match="reserved MT RPC type"):
            mt.decode_mt_frame(reserved_wire)

    with pytest.raises(mt.MtFrameError, match="SYS_PING SRSP"):
        mt.decode_sys_ping_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x02, payload=b"\x01\x00"))
    with pytest.raises(mt.MtFrameError, match="2 bytes"):
        mt.decode_sys_ping_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x01"))
    with pytest.raises(mt.MtFrameError, match="SYS_RESET_IND AREQ"):
        mt.decode_sys_reset_ind(mt.MtFrame(cmd0=0x41, cmd1=0x01, payload=b"\x00" * 6))
    with pytest.raises(mt.MtFrameError, match="6 bytes"):
        mt.decode_sys_reset_ind(mt.MtFrame(cmd0=0x41, cmd1=0x80, payload=b"\x01\x02"))
    with pytest.raises(mt.MtFrameError, match="3 bytes"):
        mt.decode_rpc_error(mt.MtFrame(cmd0=0x60, cmd1=0x00, payload=b"\x01\x21"))


def test_mt_deframer_streaming_resync_and_bounded_buffer() -> None:
    valid_a = mt.encode_sys_ping()
    valid_b = mt.encode_mt_frame(0x61, 0x7F, bytes((0, 1, 2, 1, 0, 0, 0)))

    # Leading noise + invalid LEN=255 + bad FCS containing an embedded valid frame + trailing valid frame
    bad_len_prefix = b"\xfe\xff\x99"
    bad_fcs_with_embedded_valid = b"\xfe\x05\x61\x01" + valid_a + b"\xff"
    stream = b"\xef\xef\x00garbage" + bad_len_prefix + bad_fcs_with_embedded_valid + valid_b + b"\xfe\x02"

    deframer = mt.MtDeframer()
    assert deframer.feed(b"") == []

    decoded: list[mt.MtFrame] = []
    for byte in stream:
        decoded.extend(deframer.feed(bytes((byte,))))

    assert len(decoded) == 2
    assert decoded[0] == mt.MtFrame(cmd0=0x21, cmd1=0x01, payload=b"")
    assert decoded[1] == mt.MtFrame(cmd0=0x61, cmd1=0x7F, payload=bytes((0, 1, 2, 1, 0, 0, 0)))
    assert deframer.dropped_frames == 2

    # Reserved RPC types rejected for both host_side=False and host_side=True, then recover cleanly
    for host_side in (False, True):
        res_deframer = mt.MtDeframer(host_side=host_side)
        for reserved_cmd0 in (0x81, 0xA1, 0xC1, 0xE1):
            body = bytes((0x00, reserved_cmd0, 0x01))
            reserved_wire = bytes((mt.MT_SOF,)) + body + bytes((mt.mt_fcs(body),))
            assert res_deframer.feed(reserved_wire) == []
        assert res_deframer.dropped_frames == 4
        assert res_deframer.feed(valid_b) == [mt.MtFrame(cmd0=0x61, cmd1=0x7F, payload=bytes((0, 1, 2, 1, 0, 0, 0)))]

    # host_side=True accepts both AREQ (SYS_RESET_IND) and SRSP, rejects SREQ, and bounds _buf under 0xFE noise
    reset_ind_wire = mt.encode_mt_frame(0x41, mt.MtSysCommand.RESET_IND, bytes((1, 2, 1, 2, 7, 2)))
    noise_deframer = mt.MtDeframer(host_side=True)
    assert noise_deframer.feed(b"\xfe\x00\x21\x01\x20") == []  # SREQ rejected on host_side=True
    assert noise_deframer.dropped_frames == 1
    assert noise_deframer.feed(reset_ind_wire) == [
        mt.MtFrame(cmd0=0x41, cmd1=mt.MtSysCommand.RESET_IND, payload=bytes((1, 2, 1, 2, 7, 2)))
    ]

    sof_noise = b"\xfe\xff\xfe\x80\x00\xfe\x05\x61\x01\x01\x02\x03\x04\x05\xff" * 200
    assert noise_deframer.feed(sof_noise) == []
    assert noise_deframer.feed(b"\xaa" * 5000) == []
    assert len(noise_deframer._buf) < mt.MT_FRAME_MAX
    assert noise_deframer.feed(valid_b) == [mt.MtFrame(cmd0=0x61, cmd1=0x7F, payload=bytes((0, 1, 2, 1, 0, 0, 0)))]

    ping_srsp_wire = bytes.fromhex("fe02610159241f")
    assert noise_deframer.feed(valid_b + ping_srsp_wire[:3]) == [
        mt.MtFrame(cmd0=0x61, cmd1=0x7F, payload=bytes((0, 1, 2, 1, 0, 0, 0)))
    ]
    assert noise_deframer.feed(ping_srsp_wire[3:]) == [mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x59\x24")]

    noise_deframer.reset()
    assert noise_deframer.dropped_frames == 0


def test_mt_frame_ergonomics_and_reset_type() -> None:
    assert int(mt.MtResetType.HARD) == 0
    assert int(mt.MtResetType.SOFT) == 1
    assert mt.encode_sys_reset_req() == bytes.fromhex("fe0141000040")
    assert mt.encode_sys_reset_req(mt.MtResetType.HARD) == bytes.fromhex("fe0141000040")
    assert mt.encode_sys_reset_req(mt.MtResetType.SOFT) == bytes.fromhex("fe0141000141")

    built = mt.MtFrame.build(mt.MtType.SREQ, mt.MtSubsystem.SYS, mt.MtSysCommand.ZS_CAPS, bytearray(b"\x01\x00\x01"))
    assert built.cmd0 == 0x21
    assert built.cmd1 == 0x73
    assert isinstance(built.payload, bytes)
    assert built.payload == b"\x01\x00\x01"
    assert isinstance(built.frame_type, mt.MtType)
    assert built.frame_type is mt.MtType.SREQ
    assert isinstance(built.subsystem, mt.MtSubsystem)
    assert built.subsystem is mt.MtSubsystem.SYS
    assert not built.is_rpc_error

    wire = built.to_bytes()
    assert wire == bytes.fromhex("fe03217301000151")
    assert mt.MtFrame.from_bytes(wire) == built
    assert mt.MtFrame.from_bytes(bytearray(wire)) == built

    with pytest.raises(mt.MtFrameError, match="trailing bytes"):
        mt.MtFrame.from_bytes(wire + b"\x00")

    custom = mt.MtFrame.build(mt.MtType.SREQ, 0x1E, 0x05)
    assert type(custom.subsystem) is int
    assert custom.subsystem == 0x1E

    assert mt.MtFrame(cmd0=0x60, cmd1=0x00, payload=b"\x01\x21\x73").is_rpc_error is True
    assert mt.MtFrame(cmd0=0x60, cmd1=0x01, payload=b"").is_rpc_error is False
    assert mt.MtFrame(cmd0=0x61, cmd1=0x00, payload=b"").is_rpc_error is False

    with pytest.raises(mt.MtFrameError, match="reserved MT RPC type"):
        _ = mt.MtFrame(cmd0=0x81, cmd1=0x00, payload=b"").frame_type

    with pytest.raises(mt.MtFrameError, match="too large"):
        mt.MtFrame.build(mt.MtType.SREQ, mt.MtSubsystem.SYS, 0x01, b"\x00" * (mt.MT_DATA_MAX + 1))
    with pytest.raises(mt.MtFrameError, match="bool"):
        mt.MtFrame.build(mt.MtType.SREQ, mt.MtSubsystem.SYS, True)
    with pytest.raises(mt.MtFrameError, match="frame_type"):
        mt.MtFrame.build(0x80, mt.MtSubsystem.SYS, 0x01)
    with pytest.raises(mt.MtFrameError, match="subsystem"):
        mt.MtFrame.build(mt.MtType.SREQ, 32, 0x01)


def test_sys_model_name_encode_and_decode() -> None:
    assert int(mt.MtSysCommand.MODEL_NAME) == 0x2F
    assert mt.encode_sys_model_name() == bytes.fromhex("fe00212f0e")

    srsp = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.MODEL_NAME, payload=b"SMLIGHT SLZB-06P7U")
    assert mt.decode_sys_model_name_srsp(srsp) == "SMLIGHT SLZB-06P7U"

    nul_padded = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.MODEL_NAME, payload=b" SMLIGHT SLZB-07Mg24 \x00\x00")
    assert mt.decode_sys_model_name_srsp(nul_padded) == "SMLIGHT SLZB-07Mg24"

    empty = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.MODEL_NAME, payload=b"\x00\x00")
    assert mt.decode_sys_model_name_srsp(empty) is None

    with pytest.raises(mt.MtFrameError, match="expected SYS_MODEL_NAME SRSP"):
        mt.decode_sys_model_name_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"SMLIGHT"))

    with pytest.raises(mt.MtFrameError, match="not valid UTF-8"):
        mt.decode_sys_model_name_srsp(mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.MODEL_NAME, payload=b"\xff\xfe"))


def test_mt_cap_gp_and_app_cnf_and_sys_version() -> None:
    znp_caps = mt.MtCap.SYS | mt.MtCap.AF | mt.MtCap.ZDO | mt.MtCap.UTIL | mt.MtCap.APP_CNF | mt.MtCap.ZS
    assert int(znp_caps) == 0x2459
    assert int(mt.MtCap.GP) == 0x0200
    assert int(mt.MtCap.APP_CNF) == 0x0400

    assert mt.encode_sys_version() == bytes.fromhex("fe00210223")

    # 9-byte ZeroStack ZNP SRSP: [2, 1, 1, 0, 4, rev=20261217 LE]
    srsp9 = mt.MtFrame(
        cmd0=0x61,
        cmd1=mt.MtSysCommand.VERSION,
        payload=bytes([2, 1, 1, 0, 4]) + (20261217).to_bytes(4, "little"),
    )
    assert mt.decode_sys_version_srsp(srsp9) == mt.MtVersionInfo(
        transport_rev=2, product=1, major_rel=1, minor_rel=0, maint_rel=4, revision=20261217
    )

    # 5-byte legacy Z-Stack 1.2 SRSP (no revision field)
    srsp5 = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.VERSION, payload=bytes([2, 0, 2, 6, 3]))
    assert mt.decode_sys_version_srsp(srsp5) == mt.MtVersionInfo(
        transport_rev=2, product=0, major_rel=2, minor_rel=6, maint_rel=3, revision=None
    )

    with pytest.raises(mt.MtFrameError, match="5 or >=9 bytes"):
        mt.decode_sys_version_srsp(
            mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.VERSION, payload=b"\x02\x01\x01\x00\x04\x00")
        )


def test_sys_crash_dump_req_and_clear() -> None:
    assert mt.encode_sys_crash_dump_req(0x0010, 64) == bytes.fromhex("fe0321381000404a")
    assert mt.encode_sys_crash_dump_clear() == bytes.fromhex("fe00213918")

    # status=0 data chunk
    chunk_srsp = mt.MtFrame(
        cmd0=0x61,
        cmd1=mt.MtSysCommand.CRASH_DUMP_REQ,
        payload=bytes([0, 0x48, 0x01, 0x00, 0x00, 4, 0xDE, 0xAD, 0xBE, 0xEF]),
    )
    assert mt.decode_sys_crash_dump_srsp(chunk_srsp) == mt.MtCrashDumpResponse(
        status=0, total_len=0x0148, offset=0, data=b"\xde\xad\xbe\xef", diag=None
    )

    # status=1 diagnostic payload (16 bytes)
    diag_payload = (
        bytes([1])
        + (0xA1B2C3D4).to_bytes(4, "little")
        + bytes([0x09])
        + (0x05060708).to_bytes(4, "little")
        + (0x0B0C).to_bytes(2, "little")
        + bytes([0x0D, 0x0E, 0x0F, 0x10])
    )
    diag_srsp = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.CRASH_DUMP_REQ, payload=diag_payload)
    assert mt.decode_sys_crash_dump_srsp(diag_srsp) == mt.MtCrashDumpResponse(
        status=1,
        total_len=0,
        offset=0,
        data=b"",
        diag=mt.MtCrashDumpDiag(
            sram_magic=0xA1B2C3D4,
            sram_diag=0x09,
            entry_magic=0x05060708,
            hw_source=0x0B0C,
            persist_status=0x0D,
            init_status=0x0E,
            read_status=0x0F,
            boot_count=0x10,
        ),
    )

    # status=2 bad request (6 bytes)
    bad_srsp = mt.MtFrame(
        cmd0=0x61,
        cmd1=mt.MtSysCommand.CRASH_DUMP_REQ,
        payload=bytes([2, 0x48, 0x01, 0x48, 0x01, 0]),
    )
    assert mt.decode_sys_crash_dump_srsp(bad_srsp) == mt.MtCrashDumpResponse(
        status=2, total_len=0x0148, offset=0x0148, data=b"", diag=None
    )

    clear_srsp = mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.CRASH_DUMP_CLEAR, payload=b"\x00")
    assert mt.decode_sys_crash_dump_clear_srsp(clear_srsp) == 0

    with pytest.raises(mt.MtFrameError, match="chunk_len"):
        mt.decode_sys_crash_dump_srsp(
            mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.CRASH_DUMP_REQ, payload=bytes([0, 0x48, 0x01, 0, 0, 4, 0xDE]))
        )
