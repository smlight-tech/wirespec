# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.runtime (ZeroStack ZNP <-> Spinel runtime switching contract)."""

from __future__ import annotations

import struct

import pytest

import wirespec
from wirespec import mt, runtime, spinel


def test_runtime_enums_exports_and_mode_parsing() -> None:
    assert wirespec.runtime is runtime
    assert runtime.AUTOBAUD_RATES == (1_000_000, 460_800, 115_200)
    assert int(runtime.RuntimeMode.NONE) == 0
    assert int(runtime.RuntimeMode.ZNP) == 1
    assert int(runtime.RuntimeMode.OT_RCP) == 2
    assert int(runtime.RuntimeMode.ZR) == 3
    assert int(runtime.RuntimeCap.ZNP) == 0x01
    assert int(runtime.RuntimeCap.OT_RCP) == 0x02
    assert int(runtime.RuntimeCap.ZR) == 0x04
    assert int(runtime.RuntimeCap.ALL) == 0x07

    assert runtime.parse_runtime_mode("znp") is runtime.RuntimeMode.ZNP
    assert runtime.parse_runtime_mode("spinel") is runtime.RuntimeMode.OT_RCP
    assert runtime.parse_runtime_mode("ot_rcp") is runtime.RuntimeMode.OT_RCP
    assert runtime.parse_runtime_mode("ot-rcp") is runtime.RuntimeMode.OT_RCP
    assert runtime.parse_runtime_mode("zr") is runtime.RuntimeMode.ZR
    assert runtime.parse_runtime_mode(1) is runtime.RuntimeMode.ZNP
    assert runtime.parse_runtime_mode(2) is runtime.RuntimeMode.OT_RCP
    assert runtime.runtime_mode_to_cap(runtime.RuntimeMode.OT_RCP) is runtime.RuntimeCap.OT_RCP

    for bad in ("unknown", 0, 4, True):
        with pytest.raises(runtime.RuntimeWireError):
            runtime.parse_runtime_mode(bad)


def test_runtime_sku_and_header_validation() -> None:
    assert runtime.validate_runtime_sku("") == b""
    assert runtime.validate_runtime_sku(b"") == b""
    assert runtime.validate_runtime_sku("SLZB-06M") == b"SLZB-06M"
    max_sku = "A" * runtime.RUNTIME_SKU_MAX
    assert runtime.validate_runtime_sku(max_sku) == max_sku.encode("ascii")

    with pytest.raises(runtime.RuntimeWireError, match="exceeds 32 bytes"):
        runtime.validate_runtime_sku("A" * (runtime.RUNTIME_SKU_MAX + 1))
    with pytest.raises(runtime.RuntimeWireError, match="printable ASCII"):
        runtime.validate_runtime_sku("bad\x1fsku")
    with pytest.raises(runtime.RuntimeWireError, match="printable ASCII"):
        runtime.validate_runtime_sku(b"bad\x7f")
    with pytest.raises(runtime.RuntimeWireError, match="printable ASCII"):
        runtime.validate_runtime_sku("SLZB-\u00e9")

    raw_hdr = struct.pack("<BBI", runtime.RuntimeMode.ZNP, runtime.RuntimeMode.OT_RCP, 7)
    assert runtime.decode_runtime_header_bytes(raw_hdr) == runtime.RuntimeHeader(
        active=runtime.RuntimeMode.ZNP,
        pending=runtime.RuntimeMode.OT_RCP,
        epoch=7,
    )

    # Unknown future runtime IDs are preserved as raw integers for forward compatibility
    future_hdr = runtime.decode_runtime_header_bytes(b"\x01\x09\x03\x00\x00\x00")
    assert future_hdr == runtime.RuntimeHeader(active=runtime.RuntimeMode.ZNP, pending=9, epoch=3)
    assert isinstance(future_hdr.active, runtime.RuntimeMode)
    assert not isinstance(future_hdr.pending, runtime.RuntimeMode)

    with pytest.raises(runtime.RuntimeWireError, match="6 bytes"):
        runtime.decode_runtime_header_bytes(b"\x01\x02\x00")


def test_mt_runtime_caps_query_and_select_wire_roundtrips() -> None:
    assert runtime.supports_zs_caps(0x2459) is True
    assert runtime.supports_zs_caps(0x0459) is False
    with pytest.raises(runtime.RuntimeWireError, match="bool"):
        runtime.supports_zs_caps(True)

    # SYS_ZS_CAPS SREQ [ver=1, want=0, window=1] -> FE 03 21 73 01 00 01 51
    caps_req = runtime.encode_mt_zs_caps_req()
    assert caps_req == bytes.fromhex("fe03217301000151")
    for bad_u8 in (True, -1, 0x100):
        with pytest.raises(runtime.RuntimeWireError, match="want"):
            runtime.encode_mt_zs_caps_req(want=bad_u8)
        with pytest.raises(runtime.RuntimeWireError, match="window"):
            runtime.encode_mt_zs_caps_req(window=bad_u8)

    features = 0x1F | ((int(runtime.RuntimeCap.ZNP | runtime.RuntimeCap.OT_RCP)) << 8)
    caps_srsp_wire = mt.encode_mt_frame(
        0x61,
        mt.MtSysCommand.ZS_CAPS,
        struct.pack("<BBBHHI", mt.MtStatus.SUCCESS, 1, 0, 512, 64, features),
    )
    caps_frame, _ = mt.decode_mt_frame(caps_srsp_wire)
    caps = runtime.decode_mt_zs_caps_srsp(caps_frame)
    assert caps == runtime.ZsCapsInfo(
        status=mt.MtStatus.SUCCESS,
        version=1,
        granted=0,
        rx_budget=512,
        nodes=64,
        features=features,
        compiled_runtimes=runtime.RuntimeCap.ZNP | runtime.RuntimeCap.OT_RCP,
    )

    with pytest.raises(mt.MtFrameError, match="SYS_ZS_CAPS SRSP"):
        runtime.decode_mt_zs_caps_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x00" * 11))
    with pytest.raises(runtime.RuntimeWireError, match="11 bytes"):
        runtime.decode_mt_zs_caps_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x73, payload=b"\x00" * 10))

    # SYS_RUNTIME_SELECT query & switch golden bytes
    assert runtime.encode_mt_runtime_query() == bytes.fromhex("fe00217f5e")
    switch_wire = runtime.encode_mt_runtime_select(runtime.RuntimeMode.OT_RCP, reset=True)
    assert switch_wire == bytes.fromhex("fe02217f02015f")

    sku_switch = runtime.encode_mt_runtime_select(runtime.RuntimeMode.ZR, reset=False, sku="SLZB-06P7")
    sku_req_frame, _ = mt.decode_mt_frame(sku_switch)
    assert sku_req_frame.payload == b"\x03\x00SLZB-06P7"

    rsp_wire = mt.encode_mt_frame(
        0x61,
        mt.MtSysCommand.RUNTIME_SELECT,
        struct.pack("<BBBI", mt.MtStatus.SUCCESS, runtime.RuntimeMode.ZNP, runtime.RuntimeMode.OT_RCP, 12),
    )
    rsp_frame, _ = mt.decode_mt_frame(rsp_wire)
    assert runtime.decode_mt_runtime_select_srsp(rsp_frame) == runtime.MtRuntimeSelectResponse(
        status=mt.MtStatus.SUCCESS,
        header=runtime.RuntimeHeader(
            active=runtime.RuntimeMode.ZNP,
            pending=runtime.RuntimeMode.OT_RCP,
            epoch=12,
        ),
    )

    # Non-zero error statuses still carry the 7-byte <BBBI> payload in ZeroStack
    invalid_param_wire = mt.encode_mt_frame(
        0x61,
        mt.MtSysCommand.RUNTIME_SELECT,
        struct.pack("<BBBI", mt.MtStatus.INVALID_PARAMETER, runtime.RuntimeMode.ZNP, runtime.RuntimeMode.ZNP, 12),
    )
    invalid_param_frame, _ = mt.decode_mt_frame(invalid_param_wire)
    assert runtime.decode_mt_runtime_select_srsp(invalid_param_frame) == runtime.MtRuntimeSelectResponse(
        status=mt.MtStatus.INVALID_PARAMETER,
        header=runtime.RuntimeHeader(
            active=runtime.RuntimeMode.ZNP,
            pending=runtime.RuntimeMode.ZNP,
            epoch=12,
        ),
    )

    failure_wire = mt.encode_mt_frame(
        0x61,
        mt.MtSysCommand.RUNTIME_SELECT,
        struct.pack("<BBBI", mt.MtStatus.FAILURE, runtime.RuntimeMode.NONE, runtime.RuntimeMode.NONE, 0),
    )
    failure_frame, _ = mt.decode_mt_frame(failure_wire)
    assert runtime.decode_mt_runtime_select_srsp(failure_frame) == runtime.MtRuntimeSelectResponse(
        status=mt.MtStatus.FAILURE,
        header=runtime.RuntimeHeader(
            active=runtime.RuntimeMode.NONE,
            pending=runtime.RuntimeMode.NONE,
            epoch=0,
        ),
    )

    with pytest.raises(runtime.RuntimeWireError, match="NONE"):
        runtime.encode_mt_runtime_select(runtime.RuntimeMode.NONE)
    with pytest.raises(runtime.RuntimeWireError, match="bool"):
        runtime.encode_mt_runtime_select(True)
    with pytest.raises(runtime.RuntimeWireError, match="unknown target"):
        runtime.encode_mt_runtime_select(99)
    with pytest.raises(mt.MtFrameError, match="SYS_RUNTIME_SELECT SRSP"):
        runtime.decode_mt_runtime_select_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x01, payload=b"\x00" * 7))
    with pytest.raises(runtime.RuntimeWireError, match="7 bytes"):
        runtime.decode_mt_runtime_select_srsp(mt.MtFrame(cmd0=0x61, cmd1=0x7F, payload=b"\x00\x01"))


def test_spinel_runtime_caps_query_and_select_wire_roundtrips() -> None:
    proto_get = runtime.encode_spinel_protocol_version_get(tid=1)
    assert spinel.decode_hdlc_frame(proto_get) == b"\x81\x02\x01"

    caps_get = runtime.encode_spinel_runtime_caps_get(tid=1)
    assert spinel.decode_hdlc_frame(caps_get) == bytes.fromhex("81028179")

    caps_is = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=1,
            prop=spinel.SpinelProperty.VENDOR_RUNTIME_CAPS,
            value=bytes((int(runtime.RuntimeCap.ZNP | runtime.RuntimeCap.OT_RCP),)),
        )
    )
    assert runtime.decode_spinel_runtime_caps(caps_is) == (runtime.RuntimeCap.ZNP | runtime.RuntimeCap.OT_RCP)

    rt_query = runtime.encode_spinel_runtime_query(tid=1)
    assert spinel.decode_hdlc_frame(rt_query) == bytes.fromhex("81028079")

    # SET [target] only (no reset byte)
    rt_switch = runtime.encode_spinel_runtime_select(runtime.RuntimeMode.ZNP, tid=2)
    assert spinel.decode_hdlc_frame(rt_switch) == bytes.fromhex("8203807901")

    rt_switch_sku = runtime.encode_spinel_runtime_select(runtime.RuntimeMode.ZNP, sku="SLZB-06M", tid=3)
    assert spinel.decode_spinel_frame(spinel.decode_hdlc_frame(rt_switch_sku)) == spinel.SpinelFrame(
        nli=0,
        tid=3,
        command=spinel.SpinelCommand.PROP_VALUE_SET,
        prop=spinel.SpinelProperty.VENDOR_RUNTIME_SELECT,
        value=b"\x01SLZB-06M",
    )

    rt_is = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=2,
            prop=spinel.SpinelProperty.VENDOR_RUNTIME_SELECT,
            value=struct.pack("<BBI", runtime.RuntimeMode.OT_RCP, runtime.RuntimeMode.ZNP, 42),
        )
    )
    assert runtime.decode_spinel_runtime_header(rt_is) == runtime.RuntimeHeader(
        active=runtime.RuntimeMode.OT_RCP,
        pending=runtime.RuntimeMode.ZNP,
        epoch=42,
    )

    # Legacy 0x3C20 PROP_VALUE_IS still decodes cleanly
    rt_legacy_is = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=2,
            prop=spinel.SpinelProperty.VENDOR_RUNTIME_SELECT_LEGACY,
            value=struct.pack("<BBI", runtime.RuntimeMode.OT_RCP, runtime.RuntimeMode.ZNP, 42),
        )
    )
    assert runtime.decode_spinel_runtime_header(rt_legacy_is) == runtime.RuntimeHeader(
        active=runtime.RuntimeMode.OT_RCP,
        pending=runtime.RuntimeMode.ZNP,
        epoch=42,
    )

    # PROP_VENDOR_MODEL_NAME (0x3C82) GET + NUL-terminated UTF-8 decode
    model_get = runtime.encode_spinel_model_name_get(tid=4)
    assert spinel.decode_hdlc_frame(model_get) == bytes.fromhex("84028279")

    model_is = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=4,
            prop=spinel.SpinelProperty.VENDOR_MODEL_NAME,
            value=b"SLZB-MR1\x00",
        )
    )
    assert runtime.decode_spinel_model_name(model_is) == "SLZB-MR1"

    # PROP_LAST_STATUS failures propagate with spinel_status intact
    not_found = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=2,
            prop=spinel.SpinelProperty.LAST_STATUS,
            value=spinel.encode_spinel_uint(spinel.SpinelStatus.PROP_NOT_FOUND),
        )
    )
    with pytest.raises(runtime.RuntimeWireError, match="PROP_NOT_FOUND") as caps_err:
        runtime.decode_spinel_runtime_caps(not_found)
    assert caps_err.value.spinel_status == spinel.SpinelStatus.PROP_NOT_FOUND

    invalid_arg = spinel.decode_spinel_hdlc(
        spinel.encode_spinel_hdlc(
            spinel.SpinelCommand.PROP_VALUE_IS,
            tid=2,
            prop=spinel.SpinelProperty.LAST_STATUS,
            value=spinel.encode_spinel_uint(spinel.SpinelStatus.INVALID_ARGUMENT),
        )
    )
    with pytest.raises(runtime.RuntimeWireError, match="INVALID_ARGUMENT") as sel_err:
        runtime.decode_spinel_runtime_header(invalid_arg)
    assert sel_err.value.spinel_status == spinel.SpinelStatus.INVALID_ARGUMENT

    unknown_status = spinel.SpinelFrame(
        nli=0,
        tid=2,
        command=spinel.SpinelCommand.PROP_VALUE_IS,
        prop=spinel.SpinelProperty.LAST_STATUS,
        value=spinel.encode_spinel_uint(200),
    )
    with pytest.raises(runtime.RuntimeWireError, match=r"status 200 \(200\)") as unk_err:
        runtime.decode_spinel_runtime_header(unknown_status)
    assert unk_err.value.spinel_status == 200

    with pytest.raises(runtime.RuntimeWireError, match="NONE"):
        runtime.encode_spinel_runtime_select(runtime.RuntimeMode.NONE)

    # Forward-compatible capability bitmasking: unknown future bits are masked off cleanly
    for raw_caps, expected in (
        (0x08, runtime.RuntimeCap.NONE),
        (0x0B, runtime.RuntimeCap.ZNP | runtime.RuntimeCap.OT_RCP),
        (0xFF, runtime.RuntimeCap.ALL),
    ):
        assert (
            runtime.decode_spinel_runtime_caps(
                spinel.SpinelFrame(
                    nli=0,
                    tid=1,
                    command=spinel.SpinelCommand.PROP_VALUE_IS,
                    prop=spinel.SpinelProperty.VENDOR_RUNTIME_CAPS,
                    value=bytes((raw_caps,)),
                )
            )
            == expected
        )

    # Negative Spinel runtime caps & header validation cases
    with pytest.raises(spinel.SpinelFrameError, match="VENDOR_RUNTIME_CAPS"):
        runtime.decode_spinel_runtime_caps(
            spinel.SpinelFrame(
                nli=0,
                tid=1,
                command=spinel.SpinelCommand.PROP_VALUE_IS,
                prop=spinel.SpinelProperty.PROTOCOL_VERSION,
                value=b"\x01",
            )
        )
    for bad_caps in (b"", b"\x01\x02"):
        with pytest.raises(runtime.RuntimeWireError, match="1 byte"):
            runtime.decode_spinel_runtime_caps(
                spinel.SpinelFrame(
                    nli=0,
                    tid=1,
                    command=spinel.SpinelCommand.PROP_VALUE_IS,
                    prop=spinel.SpinelProperty.VENDOR_RUNTIME_CAPS,
                    value=bad_caps,
                )
            )
    with pytest.raises(spinel.SpinelFrameError, match="VENDOR_RUNTIME_SELECT"):
        runtime.decode_spinel_runtime_header(
            spinel.SpinelFrame(
                nli=0,
                tid=1,
                command=spinel.SpinelCommand.PROP_VALUE_IS,
                prop=spinel.SpinelProperty.PROTOCOL_VERSION,
                value=b"\x01\x02\x00\x00\x00\x00",
            )
        )


def test_runtime_mode_methods_header_pending_and_buffer_inputs() -> None:
    assert runtime.RuntimeMode.parse("znp") is runtime.RuntimeMode.ZNP
    assert runtime.RuntimeMode.parse(" SPINEL ") is runtime.RuntimeMode.OT_RCP
    assert runtime.RuntimeMode.parse(3) is runtime.RuntimeMode.ZR
    assert runtime.RuntimeMode.ZNP.cap is runtime.RuntimeCap.ZNP
    assert runtime.RuntimeMode.OT_RCP.cap is runtime.RuntimeCap.OT_RCP
    assert runtime.RuntimeMode.ZR.cap is runtime.RuntimeCap.ZR

    with pytest.raises(runtime.RuntimeWireError, match="no capability bit"):
        _ = runtime.RuntimeMode.NONE.cap

    for bad in ("bad", 0, 4, True):
        with pytest.raises(runtime.RuntimeWireError):
            runtime.RuntimeMode.parse(bad)

    assert runtime.RuntimeHeader(runtime.RuntimeMode.ZNP, runtime.RuntimeMode.NONE, 1).is_pending_switch is False
    assert runtime.RuntimeHeader(runtime.RuntimeMode.ZNP, runtime.RuntimeMode.ZNP, 1).is_pending_switch is False
    assert runtime.RuntimeHeader(runtime.RuntimeMode.ZNP, runtime.RuntimeMode.OT_RCP, 1).is_pending_switch is True
    assert runtime.RuntimeHeader(runtime.RuntimeMode.NONE, runtime.RuntimeMode.ZNP, 1).is_pending_switch is True
    assert runtime.RuntimeHeader(runtime.RuntimeMode.ZNP, 9, 1).is_pending_switch is True

    raw = bytearray(struct.pack("<BBI", runtime.RuntimeMode.ZNP, runtime.RuntimeMode.OT_RCP, 7))
    assert runtime.decode_runtime_header_bytes(raw).is_pending_switch is True
    assert runtime.validate_runtime_sku(memoryview(b"SLZB-06M")) == b"SLZB-06M"
