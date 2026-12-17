# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""ZeroStack runtime mode switching wire codecs (MT and Spinel)."""

from __future__ import annotations

import struct
from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Final, Self, SupportsInt

from .mt import (
    MtCap,
    MtFrame,
    MtFrameError,
    MtSubsystem,
    MtSysCommand,
    MtType,
    encode_mt_frame,
    mt_cmd0,
)
from .spinel import (
    SpinelCommand,
    SpinelFrame,
    SpinelFrameError,
    SpinelProperty,
    SpinelStatus,
    decode_last_status,
    encode_prop_get,
    encode_prop_set,
)

__all__ = [
    "AUTOBAUD_RATES",
    "MT_ZS_CAPS_FAST_BACKUP",
    "MT_ZS_CAPS_RUNTIME_MASK",
    "MT_ZS_CAPS_RUNTIME_SHIFT",
    "MT_ZS_CAPS_VERSION",
    "RUNTIME_SKU_MAX",
    "MtRuntimeSelectResponse",
    "RuntimeCap",
    "RuntimeHeader",
    "RuntimeMode",
    "RuntimeWireError",
    "ZsCapsInfo",
    "decode_mt_runtime_select_srsp",
    "decode_mt_zs_caps_srsp",
    "decode_runtime_header_bytes",
    "decode_spinel_model_name",
    "decode_spinel_runtime_caps",
    "decode_spinel_runtime_header",
    "encode_mt_runtime_query",
    "encode_mt_runtime_select",
    "encode_mt_zs_caps_req",
    "encode_spinel_model_name_get",
    "encode_spinel_protocol_version_get",
    "encode_spinel_runtime_caps_get",
    "encode_spinel_runtime_query",
    "encode_spinel_runtime_select",
    "parse_runtime_mode",
    "runtime_mode_to_cap",
    "supports_fast_backup",
    "supports_zs_caps",
    "validate_runtime_sku",
]

RUNTIME_SKU_MAX: Final = 32
AUTOBAUD_RATES: Final[tuple[int, ...]] = (1_000_000, 460_800, 115_200)

MT_ZS_CAPS_VERSION: Final = 1
MT_ZS_CAPS_FAST_BACKUP: Final = 1 << 4
MT_ZS_CAPS_RUNTIME_SHIFT: Final = 8
MT_ZS_CAPS_RUNTIME_MASK: Final = 0x0700

_RUNTIME_HEADER_STRUCT: Final = struct.Struct("<BBI")
_MT_RUNTIME_SELECT_SRSP_STRUCT: Final = struct.Struct("<BBBI")
_MT_ZS_CAPS_SRSP_STRUCT: Final = struct.Struct("<BBBHHI")


class RuntimeWireError(ValueError):
    """Invalid runtime-switch payload or firmware rejection response."""

    def __init__(self, message: str, *, spinel_status: int | None = None) -> None:
        super().__init__(message)
        self.spinel_status = spinel_status


class RuntimeMode(IntEnum):
    """ZeroStack persisted runtime identifier (`ZSRT`)."""

    NONE = 0
    ZNP = 1
    OT_RCP = 2
    ZR = 3

    @classmethod
    def parse(cls, value: str | SupportsInt) -> Self:
        """Parse a runtime mode name (`znp`, `spinel`/`ot_rcp`, `zr`) or code."""
        if isinstance(value, bool):
            raise RuntimeWireError("runtime mode must be a mode name or integer, got bool")

        if isinstance(value, str):
            key = value.strip().lower()
            mode = _MODE_ALIASES.get(key)
            if mode is None:
                raise RuntimeWireError(f"unknown runtime mode {value!r}")
            return mode

        code = int(value)
        try:
            parsed = cls(code)
        except ValueError as err:
            raise RuntimeWireError(f"unknown runtime mode code: {code}") from err

        if parsed is cls.NONE:
            raise RuntimeWireError("runtime mode NONE (0) is not selectable")

        return parsed

    @property
    def cap(self) -> RuntimeCap:
        """Return the `RuntimeCap` bit corresponding to this mode."""
        cap = _MODE_TO_CAP.get(self)
        if cap is None:
            raise RuntimeWireError(f"runtime mode {self.name} ({int(self)}) has no capability bit")
        return cap


class RuntimeCap(IntFlag):
    """Compiled-runtime bitmask reported by `SYS_ZS_CAPS` and `PROP_VENDOR_RUNTIME_CAPS`."""

    NONE = 0x00
    ZNP = 1 << (RuntimeMode.ZNP - 1)
    OT_RCP = 1 << (RuntimeMode.OT_RCP - 1)
    ZR = 1 << (RuntimeMode.ZR - 1)
    ALL = ZNP | OT_RCP | ZR


@dataclass(frozen=True, slots=True)
class RuntimeHeader:
    """ZeroStack runtime header (`active`, `pending`, switch `epoch`)."""

    active: RuntimeMode | int
    pending: RuntimeMode | int
    epoch: int

    @property
    def is_pending_switch(self) -> bool:
        """Return True when a different runtime switch target is pending."""
        return self.pending not in (RuntimeMode.NONE, self.active)


@dataclass(frozen=True, slots=True)
class ZsCapsInfo:
    """Decoded `SYS_ZS_CAPS` (`0x61 0x73`) SRSP payload."""

    status: int
    version: int
    granted: int
    rx_budget: int
    nodes: int
    features: int
    compiled_runtimes: RuntimeCap


@dataclass(frozen=True, slots=True)
class MtRuntimeSelectResponse:
    """Decoded `SYS_RUNTIME_SELECT` (`0x61 0x7F`) SRSP payload."""

    status: int
    header: RuntimeHeader


_MODE_ALIASES: Final[dict[str, RuntimeMode]] = {
    "znp": RuntimeMode.ZNP,
    "spinel": RuntimeMode.OT_RCP,
    "ot_rcp": RuntimeMode.OT_RCP,
    "ot-rcp": RuntimeMode.OT_RCP,
    "rcp": RuntimeMode.OT_RCP,
    "zr": RuntimeMode.ZR,
}

_MODE_TO_CAP: Final[dict[RuntimeMode, RuntimeCap]] = {
    RuntimeMode.ZNP: RuntimeCap.ZNP,
    RuntimeMode.OT_RCP: RuntimeCap.OT_RCP,
    RuntimeMode.ZR: RuntimeCap.ZR,
}


def parse_runtime_mode(value: str | SupportsInt) -> RuntimeMode:
    """Parse a runtime mode name (`znp`, `spinel`/`ot_rcp`, `zr`) or code."""
    return RuntimeMode.parse(value)


def _require_selectable_mode(target: RuntimeMode | SupportsInt) -> RuntimeMode:
    if isinstance(target, bool):
        raise RuntimeWireError("target runtime mode must be an integer, got bool")

    try:
        mode = RuntimeMode(int(target))
    except ValueError as err:
        raise RuntimeWireError(f"unknown target runtime mode: {target!r}") from err

    if mode is RuntimeMode.NONE:
        raise RuntimeWireError("cannot select RuntimeMode.NONE (0)")

    return mode


def runtime_mode_to_cap(mode: RuntimeMode) -> RuntimeCap:
    """Return the `RuntimeCap` bit corresponding to `mode`."""
    return _require_selectable_mode(mode).cap


def validate_runtime_sku(sku: Buffer | str) -> bytes:
    """Validate optional SKU payload (empty or 1..=32 printable ASCII `0x20..=0x7E`)."""
    if isinstance(sku, str):
        try:
            raw = sku.encode("ascii")
        except UnicodeEncodeError as err:
            raise RuntimeWireError("runtime SKU must be printable ASCII (0x20..=0x7E)") from err
    else:
        raw = bytes(memoryview(sku).cast("B"))

    if len(raw) > RUNTIME_SKU_MAX:
        raise RuntimeWireError(f"runtime SKU exceeds {RUNTIME_SKU_MAX} bytes: got {len(raw)}")

    for idx, byte in enumerate(raw):
        if byte < 0x20 or byte > 0x7E:
            raise RuntimeWireError(f"runtime SKU byte at index {idx} (0x{byte:02X}) is not printable ASCII")

    return raw


def _decode_runtime_code(code: int) -> RuntimeMode | int:
    try:
        return RuntimeMode(code)
    except ValueError:
        return code


def _decode_header_fields(active_raw: int, pending_raw: int, epoch: int) -> RuntimeHeader:
    return RuntimeHeader(
        active=_decode_runtime_code(active_raw),
        pending=_decode_runtime_code(pending_raw),
        epoch=epoch,
    )


def decode_runtime_header_bytes(data: Buffer) -> RuntimeHeader:
    """Decode the 6-byte runtime header `[active: u8, pending: u8, epoch: u32 LE]`."""
    view = memoryview(data).cast("B")
    if len(view) != _RUNTIME_HEADER_STRUCT.size:
        raise RuntimeWireError(f"runtime header must be {_RUNTIME_HEADER_STRUCT.size} bytes, got {len(view)}")

    active_raw, pending_raw, epoch = _RUNTIME_HEADER_STRUCT.unpack(view)
    return _decode_header_fields(active_raw, pending_raw, epoch)


def supports_zs_caps(ping_capabilities: SupportsInt) -> bool:
    """Return True if `SYS_PING` capabilities advertise `MT_CAP_ZS` (`0x2000`)."""
    if isinstance(ping_capabilities, bool):
        raise RuntimeWireError("ping_capabilities must be an integer, got bool")

    return bool(int(ping_capabilities) & int(MtCap.ZS))


def supports_fast_backup(caps: ZsCapsInfo) -> bool:
    """Return True if `SYS_ZS_CAPS` advertises `SYS_ZS_BACKUP_EXPORT` / `IMPORT` (`1 << 4`)."""
    return bool(caps.granted & MT_ZS_CAPS_FAST_BACKUP) or bool(caps.features & MT_ZS_CAPS_FAST_BACKUP)


def encode_mt_zs_caps_req(*, want: int = 0, window: int = 1) -> bytes:
    """Encode `SYS_ZS_CAPS` SREQ (`0x21 0x73`, `[ver=1, want, window]`; `want=0` keeps Legacy MT)."""
    if isinstance(want, bool) or not 0 <= want <= 0xFF:
        raise RuntimeWireError(f"want must fit in uint8, got {want!r}")
    if isinstance(window, bool) or not 0 <= window <= 0xFF:
        raise RuntimeWireError(f"window must fit in uint8, got {window!r}")

    return encode_mt_frame(
        mt_cmd0(MtType.SREQ, MtSubsystem.SYS),
        MtSysCommand.ZS_CAPS,
        bytes((MT_ZS_CAPS_VERSION, want, window)),
    )


def decode_mt_zs_caps_srsp(frame: MtFrame) -> ZsCapsInfo:
    """Decode `SYS_ZS_CAPS` SRSP (`0x61 0x73`, 11 bytes `<BBBHHI`)."""
    expected_cmd0 = mt_cmd0(MtType.SRSP, MtSubsystem.SYS)
    if frame.cmd0 != expected_cmd0 or frame.cmd1 != MtSysCommand.ZS_CAPS:
        raise MtFrameError(f"expected SYS_ZS_CAPS SRSP (0x61 0x73), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")

    if len(frame.payload) != _MT_ZS_CAPS_SRSP_STRUCT.size:
        raise RuntimeWireError(
            f"SYS_ZS_CAPS SRSP must be {_MT_ZS_CAPS_SRSP_STRUCT.size} bytes, got {len(frame.payload)}"
        )

    status, version, granted, rx_budget, nodes, features = _MT_ZS_CAPS_SRSP_STRUCT.unpack(frame.payload)
    compiled = RuntimeCap((features & MT_ZS_CAPS_RUNTIME_MASK) >> MT_ZS_CAPS_RUNTIME_SHIFT)

    return ZsCapsInfo(
        status=status,
        version=version,
        granted=granted,
        rx_budget=rx_budget,
        nodes=nodes,
        features=features,
        compiled_runtimes=compiled,
    )


def encode_mt_runtime_query() -> bytes:
    """Encode empty `SYS_RUNTIME_SELECT` SREQ (`0x21 0x7F`) header query."""
    return encode_mt_frame(mt_cmd0(MtType.SREQ, MtSubsystem.SYS), MtSysCommand.RUNTIME_SELECT)


def encode_mt_runtime_select(
    target: RuntimeMode | SupportsInt,
    *,
    reset: bool = True,
    sku: Buffer | str = b"",
) -> bytes:
    """Encode `SYS_RUNTIME_SELECT` SREQ `[target, reset (0|1), *sku]`."""
    mode = _require_selectable_mode(target)
    sku_bytes = validate_runtime_sku(sku)
    payload = bytes((int(mode), 1 if reset else 0)) + sku_bytes
    return encode_mt_frame(mt_cmd0(MtType.SREQ, MtSubsystem.SYS), MtSysCommand.RUNTIME_SELECT, payload)


def decode_mt_runtime_select_srsp(frame: MtFrame) -> MtRuntimeSelectResponse:
    """Decode `SYS_RUNTIME_SELECT` SRSP (`0x61 0x7F`, fixed 7 bytes `<BBBI`)."""
    expected_cmd0 = mt_cmd0(MtType.SRSP, MtSubsystem.SYS)
    if frame.cmd0 != expected_cmd0 or frame.cmd1 != MtSysCommand.RUNTIME_SELECT:
        raise MtFrameError(f"expected SYS_RUNTIME_SELECT SRSP (0x61 0x7F), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")

    if len(frame.payload) != _MT_RUNTIME_SELECT_SRSP_STRUCT.size:
        raise RuntimeWireError(
            f"SYS_RUNTIME_SELECT SRSP must be {_MT_RUNTIME_SELECT_SRSP_STRUCT.size} bytes, got {len(frame.payload)}"
        )

    status, active_raw, pending_raw, epoch = _MT_RUNTIME_SELECT_SRSP_STRUCT.unpack(frame.payload)
    header = _decode_header_fields(active_raw, pending_raw, epoch)
    return MtRuntimeSelectResponse(status=status, header=header)


def encode_spinel_protocol_version_get(*, tid: SupportsInt = 1, nli: SupportsInt = 0) -> bytes:
    """Encode HDLC-Lite Spinel `PROP_VALUE_GET(PROTOCOL_VERSION)`."""
    return encode_prop_get(SpinelProperty.PROTOCOL_VERSION, tid=tid, nli=nli)


def encode_spinel_runtime_caps_get(*, tid: SupportsInt = 1, nli: SupportsInt = 0) -> bytes:
    """Encode HDLC-Lite Spinel `PROP_VALUE_GET(VENDOR_RUNTIME_CAPS)`."""
    return encode_prop_get(SpinelProperty.VENDOR_RUNTIME_CAPS, tid=tid, nli=nli)


def _raise_if_last_status(frame: SpinelFrame, property_name: str) -> None:
    if frame.command == SpinelCommand.PROP_VALUE_IS and frame.prop == SpinelProperty.LAST_STATUS:
        status = decode_last_status(frame)
        try:
            name = SpinelStatus(status).name
        except ValueError:
            name = str(status)
        raise RuntimeWireError(
            f"Spinel {property_name} failed with status {name} ({status})",
            spinel_status=status,
        )


def decode_spinel_runtime_caps(frame: SpinelFrame) -> RuntimeCap:
    """Decode `PROP_VALUE_IS(VENDOR_RUNTIME_CAPS)` 1-byte bitmask."""
    _raise_if_last_status(frame, "PROP_VENDOR_RUNTIME_CAPS")

    if frame.command != SpinelCommand.PROP_VALUE_IS or frame.prop != SpinelProperty.VENDOR_RUNTIME_CAPS:
        raise SpinelFrameError(
            f"expected PROP_VALUE_IS(VENDOR_RUNTIME_CAPS), got command={frame.command} prop={frame.prop!r}"
        )

    if len(frame.value) != 1:
        raise RuntimeWireError(f"PROP_VENDOR_RUNTIME_CAPS payload must be 1 byte, got {len(frame.value)}")

    return RuntimeCap(frame.value[0] & int(RuntimeCap.ALL))


def encode_spinel_runtime_query(*, tid: SupportsInt = 1, nli: SupportsInt = 0) -> bytes:
    """Encode HDLC-Lite Spinel `PROP_VALUE_GET(VENDOR_RUNTIME_SELECT)`."""
    return encode_prop_get(SpinelProperty.VENDOR_RUNTIME_SELECT, tid=tid, nli=nli)


def encode_spinel_runtime_select(
    target: RuntimeMode | SupportsInt,
    *,
    sku: Buffer | str = b"",
    tid: SupportsInt = 1,
    nli: SupportsInt = 0,
) -> bytes:
    """Encode HDLC-Lite Spinel `PROP_VALUE_SET(VENDOR_RUNTIME_SELECT, [target, *sku])` (resets RCP)."""
    mode = _require_selectable_mode(target)
    sku_bytes = validate_runtime_sku(sku)
    payload = bytes((int(mode),)) + sku_bytes
    return encode_prop_set(SpinelProperty.VENDOR_RUNTIME_SELECT, payload, tid=tid, nli=nli)


def decode_spinel_runtime_header(frame: SpinelFrame) -> RuntimeHeader:
    """Decode `PROP_VALUE_IS(VENDOR_RUNTIME_SELECT)` (or legacy `0x3C20`) into `RuntimeHeader`."""
    _raise_if_last_status(frame, "PROP_VENDOR_RUNTIME_SELECT")

    if frame.command != SpinelCommand.PROP_VALUE_IS or frame.prop not in (
        SpinelProperty.VENDOR_RUNTIME_SELECT,
        SpinelProperty.VENDOR_RUNTIME_SELECT_LEGACY,
    ):
        raise SpinelFrameError(
            f"expected PROP_VALUE_IS(VENDOR_RUNTIME_SELECT), got command={frame.command} prop={frame.prop!r}"
        )

    return decode_runtime_header_bytes(frame.value)


def encode_spinel_model_name_get(*, tid: SupportsInt = 1, nli: SupportsInt = 0) -> bytes:
    """Encode HDLC-Lite Spinel `PROP_VALUE_GET(VENDOR_MODEL_NAME)` (`0x3C82`)."""
    return encode_prop_get(SpinelProperty.VENDOR_MODEL_NAME, tid=tid, nli=nli)


def decode_spinel_model_name(frame: SpinelFrame) -> str:
    """Decode `PROP_VALUE_IS(VENDOR_MODEL_NAME)` NUL-terminated UTF-8 string."""
    _raise_if_last_status(frame, "PROP_VENDOR_MODEL_NAME")

    if frame.command != SpinelCommand.PROP_VALUE_IS or frame.prop != SpinelProperty.VENDOR_MODEL_NAME:
        raise SpinelFrameError(
            f"expected PROP_VALUE_IS(VENDOR_MODEL_NAME), got command={frame.command} prop={frame.prop!r}"
        )

    raw = frame.value.rstrip(b"\x00")
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError as err:
        raise SpinelFrameError(f"PROP_VENDOR_MODEL_NAME payload is not valid UTF-8: {err}") from err
