# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Pure, zero-I/O SLZB-OS v1, v2, and v3 HTTP control wire specification.

Protocol summary:
- **v3 (SLZB-OS 3.5.0+, REST JSON `/api/v3/...`):**
  - Info / health probe: `GET /api/v3/health` (public, returns `{"ok": true, "fw": "<version>"}`).
  - Enter bootloader: `POST /api/v3/radios/<1..3>/bootloader` with header `X-SLZB-UI: 1`.
    Note 1-based route numbering: `chip_index=0 -> /radios/1`, `chip_index=1 -> /radios/2`,
    `chip_index=2 -> /radios/3`.
  - Restart radio: `POST /api/v3/radios/<1..3>/restart` with header `X-SLZB-UI: 1`.
  - Action response: HTTP 200 JSON `{"ok": true, ...}`; errors return HTTP 4xx/5xx JSON
    `{"error": {"code": "<snake_case>", ...}}`.
- **v2 (SLZB-OS 2.x-3.4.x, `/api2` + `/ha_info`):**
  - Info: `GET /ha_info` (returns `{"Info": {...}}`).
  - Commands: `GET /api2?action=4&cmd=<1|2>[&idx=<chip_index>]` (`chip_index == 0` omits `idx`).
    Returns HTTP 200 `"ok"`.
- **v1 (legacy SLZB-OS, `/api`):**
  - Info: `GET /api?action=0&page=0` (dashboard JSON object).
  - Commands: `GET /api?action=4&cmd=<1|2>` (single-radio, `chip_index == 0` only).
    Returns HTTP 200 `"ok"`.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from types import MappingProxyType
from urllib.parse import urlencode

__all__ = [
    "SLZB_V3_MAX_CHIP_INDEX",
    "SLZB_V3_UI_HEADER",
    "SlzbAction",
    "SlzbActionResult",
    "SlzbCommand",
    "SlzbDeviceInfo",
    "SlzbHttpRequest",
    "SlzbOsApiVersion",
    "SlzbWireError",
    "build_enter_bootloader_request",
    "build_info_request",
    "build_restart_radio_request",
    "parse_action_response",
    "parse_info_response",
]

SLZB_V3_UI_HEADER: tuple[str, str] = ("X-SLZB-UI", "1")
SLZB_V3_MAX_CHIP_INDEX = 2


class SlzbWireError(ValueError):
    """Protocol or HTTP wire error for SLZB-OS HTTP control responses."""

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class SlzbOsApiVersion(StrEnum):
    """SLZB-OS HTTP control API generation."""

    V1 = "v1"
    V2 = "v2"
    V3 = "v3"


class SlzbAction(IntEnum):
    """SLZB-OS `/api` and `/api2` `action` query parameter codes."""

    GET_PAGE = 0
    CMD = 4


class SlzbCommand(IntEnum):
    """SLZB-OS `/api` and `/api2` `cmd` query parameter codes for `action=4`."""

    ZB_ROUTER_RECON = 0
    ZB_RST = 1
    ZB_BSL = 2
    ESP_RES = 3


@dataclass(frozen=True, slots=True)
class SlzbHttpRequest:
    """Transport-agnostic HTTP request descriptor for SLZB-OS control endpoints."""

    method: str
    path: str
    query: tuple[tuple[str, str], ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""

    @property
    def request_target(self) -> str:
        """Return the deterministic HTTP request-target (`path` or `path?query`)."""
        if not self.query:
            return self.path
        return f"{self.path}?{urlencode(self.query)}"


@dataclass(frozen=True, slots=True)
class SlzbDeviceInfo:
    """Parsed SLZB-OS device info / health response."""

    api_version: SlzbOsApiVersion
    model: str | None = None
    sw_version: str | None = None
    raw: Mapping[str, object] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.raw, MappingProxyType):
            object.__setattr__(self, "raw", MappingProxyType(dict(self.raw)))


@dataclass(frozen=True, slots=True)
class SlzbActionResult:
    """Parsed SLZB-OS control action response."""

    api_version: SlzbOsApiVersion
    status: int
    ok: bool
    message: str


def _validate_api_version(version: SlzbOsApiVersion) -> SlzbOsApiVersion:
    if not isinstance(version, SlzbOsApiVersion):
        raise ValueError(f"unsupported SLZB-OS API version: {version!r}")
    return version


def _validate_chip_index(version: SlzbOsApiVersion, chip_index: int) -> int:
    if isinstance(chip_index, bool):
        raise ValueError("chip_index must be an integer, got bool")
    if chip_index < 0:
        raise ValueError(f"chip_index must be non-negative, got {chip_index}")
    if version is SlzbOsApiVersion.V1 and chip_index != 0:
        raise ValueError(f"SLZB-OS v1 (/api) is single-radio and only supports chip_index=0, got {chip_index}")
    if version is SlzbOsApiVersion.V3 and chip_index > SLZB_V3_MAX_CHIP_INDEX:
        raise ValueError(
            f"SLZB-OS v3 (/api/v3/radios/:idx) supports chip_index 0..{SLZB_V3_MAX_CHIP_INDEX}, got {chip_index}"
        )
    return chip_index


def _extract_v3_error_code(body: bytes) -> tuple[str | None, str | None]:
    try:
        parsed: object = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    if not isinstance(parsed, dict):
        return None, None
    err = parsed.get("error")
    if not isinstance(err, dict):
        return None, None
    code = err.get("code")
    msg = err.get("message")
    return (
        code if isinstance(code, str) and code else None,
        msg if isinstance(msg, str) and msg else None,
    )


def _validate_http_status(status: int, *, context: str, version: SlzbOsApiVersion, body: bytes) -> None:
    if isinstance(status, bool):
        raise SlzbWireError(f"{context}: HTTP status must be an integer, got bool")
    if status != 200:
        if version is SlzbOsApiVersion.V3:
            code, msg = _extract_v3_error_code(body)
            if code is not None:
                detail = f"{code}: {msg}" if msg is not None else code
                raise SlzbWireError(f"{context}: HTTP {status} ({detail})", status=status, code=code)
        raise SlzbWireError(f"{context}: expected HTTP 200, got HTTP {status}", status=status)


def _decode_utf8(body: bytes, *, context: str, status: int) -> str:
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError as err:
        raise SlzbWireError(f"{context}: response body is not valid UTF-8", status=status) from err


def _as_str_object_dict(value: object, *, context: str, status: int) -> dict[str, object]:
    if not isinstance(value, dict):
        raise SlzbWireError(
            f"{context}: expected JSON object, got {type(value).__name__}",
            status=status,
        )
    return {str(k): v for k, v in value.items()}


def _first_non_empty_str(mapping: Mapping[str, object], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _build_legacy_cmd_request(version: SlzbOsApiVersion, cmd: SlzbCommand, chip_index: int) -> SlzbHttpRequest:
    base_query: tuple[tuple[str, str], ...] = (
        ("action", str(int(SlzbAction.CMD))),
        ("cmd", str(int(cmd))),
    )
    if version is SlzbOsApiVersion.V2:
        query = (*base_query, ("idx", str(chip_index))) if chip_index > 0 else base_query
        return SlzbHttpRequest(method="GET", path="/api2", query=query)
    return SlzbHttpRequest(method="GET", path="/api", query=base_query)


def build_info_request(version: SlzbOsApiVersion) -> SlzbHttpRequest:
    """Build the SLZB-OS device info / health HTTP request for v1, v2, or v3."""
    api_version = _validate_api_version(version)
    if api_version is SlzbOsApiVersion.V3:
        return SlzbHttpRequest(method="GET", path="/api/v3/health")
    if api_version is SlzbOsApiVersion.V2:
        return SlzbHttpRequest(method="GET", path="/ha_info")
    return SlzbHttpRequest(
        method="GET",
        path="/api",
        query=(("action", str(int(SlzbAction.GET_PAGE))), ("page", "0")),
    )


def parse_info_response(version: SlzbOsApiVersion, status: int, body: bytes) -> SlzbDeviceInfo:
    """Parse an SLZB-OS v1, v2, or v3 HTTP device info / health response."""
    api_version = _validate_api_version(version)
    context = f"SLZB-OS {api_version.value} info response"
    _validate_http_status(status, context=context, version=api_version, body=body)

    text = _decode_utf8(body, context=context, status=status)
    stripped = text.strip()
    if stripped == "URL NOT FOUND":
        raise SlzbWireError(f"{context}: endpoint returned 'URL NOT FOUND'", status=status)

    try:
        parsed: object = json.loads(stripped)
    except json.JSONDecodeError as err:
        raise SlzbWireError(f"{context}: invalid JSON ({err.msg})", status=status) from err

    root = _as_str_object_dict(parsed, context=context, status=status)

    if api_version is SlzbOsApiVersion.V3:
        if root.get("ok") is not True:
            raise SlzbWireError(f"{context}: expected 'ok': true in /api/v3/health response", status=status)
        return SlzbDeviceInfo(
            api_version=api_version,
            model=_first_non_empty_str(root, ("model", "name")),
            sw_version=_first_non_empty_str(root, ("fw", "sw_version")),
            raw=MappingProxyType(root),
        )

    if api_version is SlzbOsApiVersion.V2:
        raw_info = root.get("Info")
        if not isinstance(raw_info, dict):
            raise SlzbWireError(
                f"{context}: missing required 'Info' JSON object",
                status=status,
            )
        info_source = _as_str_object_dict(raw_info, context=f"{context}['Info']", status=status)
    else:
        raw_info = root.get("Info")
        if isinstance(raw_info, dict):
            info_source = _as_str_object_dict(raw_info, context=f"{context}['Info']", status=status)
        else:
            info_source = root

    return SlzbDeviceInfo(
        api_version=api_version,
        model=_first_non_empty_str(info_source, ("model", "hostname")),
        sw_version=_first_non_empty_str(info_source, ("sw_version", "fw_ver")),
        raw=MappingProxyType(root),
    )


def build_enter_bootloader_request(version: SlzbOsApiVersion, chip_index: int = 0) -> SlzbHttpRequest:
    """Build the SLZB-OS HTTP request to put a radio chip into bootloader mode."""
    api_version = _validate_api_version(version)
    idx = _validate_chip_index(api_version, chip_index)
    if api_version is SlzbOsApiVersion.V3:
        return SlzbHttpRequest(
            method="POST",
            path=f"/api/v3/radios/{idx + 1}/bootloader",
            headers=(SLZB_V3_UI_HEADER,),
        )
    return _build_legacy_cmd_request(api_version, SlzbCommand.ZB_BSL, idx)


def build_restart_radio_request(version: SlzbOsApiVersion, chip_index: int = 0) -> SlzbHttpRequest:
    """Build the SLZB-OS HTTP request to restart a radio chip."""
    api_version = _validate_api_version(version)
    idx = _validate_chip_index(api_version, chip_index)
    if api_version is SlzbOsApiVersion.V3:
        return SlzbHttpRequest(
            method="POST",
            path=f"/api/v3/radios/{idx + 1}/restart",
            headers=(SLZB_V3_UI_HEADER,),
        )
    return _build_legacy_cmd_request(api_version, SlzbCommand.ZB_RST, idx)


def parse_action_response(version: SlzbOsApiVersion, status: int, body: bytes) -> SlzbActionResult:
    """Parse an SLZB-OS v1, v2, or v3 HTTP control action response."""
    api_version = _validate_api_version(version)
    context = f"SLZB-OS {api_version.value} action response"
    _validate_http_status(status, context=context, version=api_version, body=body)

    text = _decode_utf8(body, context=context, status=status)
    stripped = text.strip()

    if api_version is SlzbOsApiVersion.V3:
        try:
            parsed: object = json.loads(stripped)
        except json.JSONDecodeError as err:
            raise SlzbWireError(f"{context}: invalid JSON ({err.msg})", status=status) from err
        root = _as_str_object_dict(parsed, context=context, status=status)
        if root.get("ok") is not True:
            raise SlzbWireError(f"{context}: expected 'ok': true in v3 action response", status=status)
        return SlzbActionResult(
            api_version=api_version,
            status=status,
            ok=True,
            message="ok",
        )

    if stripped.lower() != "ok":
        raise SlzbWireError(
            f"{context}: expected 'ok' response body, got {stripped!r}",
            status=status,
        )
    return SlzbActionResult(
        api_version=api_version,
        status=status,
        ok=True,
        message=stripped,
    )
