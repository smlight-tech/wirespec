# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Golden wire-vector tests for `wirespec.slzb` (SLZB-OS v1, v2, and v3 HTTP control)."""

from __future__ import annotations

import json
from types import MappingProxyType

import pytest

from wirespec.slzb import (
    SLZB_V3_UI_HEADER,
    SlzbAction,
    SlzbActionResult,
    SlzbCommand,
    SlzbDeviceInfo,
    SlzbHttpRequest,
    SlzbOsApiVersion,
    SlzbWireError,
    build_enter_bootloader_request,
    build_info_request,
    build_restart_radio_request,
    parse_action_response,
    parse_info_response,
)


def test_enums_and_request_target() -> None:
    assert SlzbOsApiVersion.V1.value == "v1"
    assert SlzbOsApiVersion.V2.value == "v2"
    assert SlzbOsApiVersion.V3.value == "v3"
    assert SlzbAction.GET_PAGE.value == 0
    assert SlzbAction.CMD.value == 4
    assert SlzbCommand.ZB_RST.value == 1
    assert SlzbCommand.ZB_BSL.value == 2

    req_no_q = SlzbHttpRequest(method="GET", path="/api/v3/health")
    assert req_no_q.request_target == "/api/v3/health"

    req_q = SlzbHttpRequest(method="GET", path="/api2", query=(("action", "4"), ("cmd", "2")))
    assert req_q.request_target == "/api2?action=4&cmd=2"


def test_build_info_requests() -> None:
    v3 = build_info_request(SlzbOsApiVersion.V3)
    assert v3 == SlzbHttpRequest(method="GET", path="/api/v3/health")
    assert v3.request_target == "/api/v3/health"

    v2 = build_info_request(SlzbOsApiVersion.V2)
    assert v2 == SlzbHttpRequest(method="GET", path="/ha_info")
    assert v2.request_target == "/ha_info"

    v1 = build_info_request(SlzbOsApiVersion.V1)
    assert v1 == SlzbHttpRequest(method="GET", path="/api", query=(("action", "0"), ("page", "0")))
    assert v1.request_target == "/api?action=0&page=0"


@pytest.mark.parametrize(
    ("version", "chip_index", "expected_method", "expected_target", "expected_headers"),
    [
        # v3 (SLZB-OS 3.5.0+): 1-based route /api/v3/radios/{1..3}/bootloader + X-SLZB-UI: 1
        (SlzbOsApiVersion.V3, 0, "POST", "/api/v3/radios/1/bootloader", (SLZB_V3_UI_HEADER,)),
        (SlzbOsApiVersion.V3, 1, "POST", "/api/v3/radios/2/bootloader", (SLZB_V3_UI_HEADER,)),
        (SlzbOsApiVersion.V3, 2, "POST", "/api/v3/radios/3/bootloader", (SLZB_V3_UI_HEADER,)),
        # v2 (SLZB-OS 2.x-3.4.x): /api2?action=4&cmd=2[&idx=<n>]
        (SlzbOsApiVersion.V2, 0, "GET", "/api2?action=4&cmd=2", ()),
        (SlzbOsApiVersion.V2, 1, "GET", "/api2?action=4&cmd=2&idx=1", ()),
        (SlzbOsApiVersion.V2, 2, "GET", "/api2?action=4&cmd=2&idx=2", ()),
        # v1 (legacy): /api?action=4&cmd=2
        (SlzbOsApiVersion.V1, 0, "GET", "/api?action=4&cmd=2", ()),
    ],
)
def test_build_enter_bootloader_request(
    version: SlzbOsApiVersion,
    chip_index: int,
    expected_method: str,
    expected_target: str,
    expected_headers: tuple[tuple[str, str], ...],
) -> None:
    req = build_enter_bootloader_request(version, chip_index=chip_index)
    assert req.method == expected_method
    assert req.request_target == expected_target
    assert req.headers == expected_headers
    assert req.body == b""


@pytest.mark.parametrize(
    ("version", "chip_index", "expected_method", "expected_target", "expected_headers"),
    [
        (SlzbOsApiVersion.V3, 0, "POST", "/api/v3/radios/1/restart", (SLZB_V3_UI_HEADER,)),
        (SlzbOsApiVersion.V3, 1, "POST", "/api/v3/radios/2/restart", (SLZB_V3_UI_HEADER,)),
        (SlzbOsApiVersion.V3, 2, "POST", "/api/v3/radios/3/restart", (SLZB_V3_UI_HEADER,)),
        (SlzbOsApiVersion.V2, 0, "GET", "/api2?action=4&cmd=1", ()),
        (SlzbOsApiVersion.V2, 1, "GET", "/api2?action=4&cmd=1&idx=1", ()),
        (SlzbOsApiVersion.V1, 0, "GET", "/api?action=4&cmd=1", ()),
    ],
)
def test_build_restart_radio_request(
    version: SlzbOsApiVersion,
    chip_index: int,
    expected_method: str,
    expected_target: str,
    expected_headers: tuple[tuple[str, str], ...],
) -> None:
    req = build_restart_radio_request(version, chip_index=chip_index)
    assert req.method == expected_method
    assert req.request_target == expected_target
    assert req.headers == expected_headers


def test_chip_index_validation() -> None:
    with pytest.raises(ValueError, match="single-radio"):
        build_enter_bootloader_request(SlzbOsApiVersion.V1, chip_index=1)
    with pytest.raises(ValueError, match="single-radio"):
        build_restart_radio_request(SlzbOsApiVersion.V1, chip_index=1)
    with pytest.raises(ValueError, match="0\\.\\.2"):
        build_enter_bootloader_request(SlzbOsApiVersion.V3, chip_index=3)
    with pytest.raises(ValueError, match="non-negative"):
        build_enter_bootloader_request(SlzbOsApiVersion.V2, chip_index=-1)
    with pytest.raises(ValueError, match="bool"):
        build_enter_bootloader_request(SlzbOsApiVersion.V3, chip_index=True)


def test_parse_info_response_v3_v2_v1() -> None:
    # v3 /api/v3/health
    v3_body = json.dumps({"ok": True, "fw": "v3.5.0"}).encode("utf-8")
    v3_info = parse_info_response(SlzbOsApiVersion.V3, 200, v3_body)
    assert isinstance(v3_info, SlzbDeviceInfo)
    assert v3_info.api_version is SlzbOsApiVersion.V3
    assert v3_info.sw_version == "v3.5.0"
    assert isinstance(v3_info.raw, MappingProxyType)

    # v3 rejects ok=false
    with pytest.raises(SlzbWireError, match="ok"):
        parse_info_response(SlzbOsApiVersion.V3, 200, b'{"ok": false, "fw": "v3.5.0"}')

    # v2 /ha_info
    v2_body = json.dumps({"Info": {"model": "SLZB-06M", "sw_version": "v3.4.8"}}).encode("utf-8")
    v2_info = parse_info_response(SlzbOsApiVersion.V2, 200, v2_body)
    assert v2_info.api_version is SlzbOsApiVersion.V2
    assert v2_info.model == "SLZB-06M"
    assert v2_info.sw_version == "v3.4.8"

    # v2 rejects missing "Info"
    with pytest.raises(SlzbWireError, match="Info"):
        parse_info_response(SlzbOsApiVersion.V2, 200, b'{"model": "SLZB-06"}')

    # v1 /api?action=0&page=0
    v1_body = json.dumps({"hostname": "slzb-06", "fw_ver": "v2.3.6"}).encode("utf-8")
    v1_info = parse_info_response(SlzbOsApiVersion.V1, 200, v1_body)
    assert v1_info.api_version is SlzbOsApiVersion.V1
    assert v1_info.model == "slzb-06"
    assert v1_info.sw_version == "v2.3.6"

    # Common errors
    with pytest.raises(SlzbWireError, match="URL NOT FOUND"):
        parse_info_response(SlzbOsApiVersion.V2, 200, b"URL NOT FOUND")
    with pytest.raises(SlzbWireError, match="HTTP 404") as exc_404:
        parse_info_response(SlzbOsApiVersion.V3, 404, b'{"error":{"code":"not_found"}}')
    assert exc_404.value.status == 404
    assert exc_404.value.code == "not_found"
    with pytest.raises(SlzbWireError, match="UTF-8"):
        parse_info_response(SlzbOsApiVersion.V3, 200, b"\xff\xfe")
    with pytest.raises(SlzbWireError, match="invalid JSON"):
        parse_info_response(SlzbOsApiVersion.V3, 200, b"not-json")


def test_parse_action_response_v3_v2_v1() -> None:
    # v3 JSON success
    v3_res = parse_action_response(SlzbOsApiVersion.V3, 200, b'{"ok":true,"needReboot":false}')
    assert v3_res == SlzbActionResult(api_version=SlzbOsApiVersion.V3, status=200, ok=True, message="ok")

    # v3 JSON errors
    with pytest.raises(SlzbWireError, match="no_radio") as exc_nr:
        parse_action_response(SlzbOsApiVersion.V3, 404, b'{"error":{"code":"no_radio"}}')
    assert exc_nr.value.status == 404
    assert exc_nr.value.code == "no_radio"

    with pytest.raises(SlzbWireError, match="cross_site") as exc_cs:
        parse_action_response(SlzbOsApiVersion.V3, 403, b'{"error":{"code":"cross_site"}}')
    assert exc_cs.value.status == 403
    assert exc_cs.value.code == "cross_site"

    with pytest.raises(SlzbWireError, match="ok"):
        parse_action_response(SlzbOsApiVersion.V3, 200, b'{"ok":false}')

    with pytest.raises(SlzbWireError, match="invalid JSON"):
        parse_action_response(SlzbOsApiVersion.V3, 200, b"ok")

    # v2 and v1 plain text "ok"
    v2_res = parse_action_response(SlzbOsApiVersion.V2, 200, b"ok\r\n")
    assert v2_res == SlzbActionResult(api_version=SlzbOsApiVersion.V2, status=200, ok=True, message="ok")

    v1_res = parse_action_response(SlzbOsApiVersion.V1, 200, b"OK")
    assert v1_res == SlzbActionResult(api_version=SlzbOsApiVersion.V1, status=200, ok=True, message="OK")

    with pytest.raises(SlzbWireError, match="missing cmd"):
        parse_action_response(SlzbOsApiVersion.V2, 200, b"missing cmd")
    with pytest.raises(SlzbWireError, match="HTTP 401") as exc_401:
        parse_action_response(SlzbOsApiVersion.V2, 401, b"Unauthorized")
    assert exc_401.value.status == 401
