# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Silicon Labs EZSP (v4-v14+ probe, bootloader, and token) wire codec.

References: Silicon Labs UG100 (EZSP Reference Guide, §3, §4, §5, §13).
"""

from __future__ import annotations

import struct
from collections.abc import Buffer
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, SupportsInt

__all__ = [
    "EZSP_EXTENDED_HEADER_LEN",
    "EZSP_FC_CALLBACK_PENDING",
    "EZSP_FC_CALLBACK_TYPE_MASK",
    "EZSP_FC_HI_FORMAT_MASK",
    "EZSP_FC_HI_FORMAT_V0",
    "EZSP_FC_HI_FORMAT_V1",
    "EZSP_FC_HI_PADDING_ENABLED",
    "EZSP_FC_HI_RESERVED_MASK",
    "EZSP_FC_HI_SECURITY_ENABLED",
    "EZSP_FC_NETWORK_INDEX_MASK",
    "EZSP_FC_OVERFLOW",
    "EZSP_FC_RESPONSE",
    "EZSP_FC_SLEEP_MODE_MASK",
    "EZSP_FC_TRUNCATED",
    "EZSP_GET_VALUE_DEFAULT_MAX_LENGTH",
    "EZSP_GET_VALUE_LENGTH_PROTOCOL_VERSION",
    "EZSP_LEGACY_HEADER_LEN",
    "EZSP_SL_STATUS_PROTOCOL_VERSION",
    "SL_STATUS_OK",
    "EzspBootloaderMode",
    "EzspCommandId",
    "EzspError",
    "EzspFrame",
    "EzspFrameError",
    "EzspMfgTokenId",
    "EzspNv3KeyId",
    "EzspStatus",
    "EzspValueId",
    "EzspVersionInfo",
    "decode_ezsp_frame",
    "decode_get_eui64_response",
    "decode_get_mfg_token_response",
    "decode_get_token_data_response",
    "decode_get_value_response",
    "decode_launch_standalone_bootloader_response",
    "decode_set_mfg_token_response",
    "decode_set_token_data_response",
    "decode_version_response",
    "encode_ezsp_frame",
    "encode_get_eui64",
    "encode_get_mfg_token",
    "encode_get_token_data",
    "encode_get_value",
    "encode_launch_standalone_bootloader",
    "encode_set_mfg_token",
    "encode_set_token_data",
    "encode_version",
]

EZSP_LEGACY_HEADER_LEN: Final = 3
EZSP_EXTENDED_HEADER_LEN: Final = 5
EZSP_SL_STATUS_PROTOCOL_VERSION: Final = 14
EZSP_GET_VALUE_LENGTH_PROTOCOL_VERSION: Final = 16
EZSP_GET_VALUE_DEFAULT_MAX_LENGTH: Final = 0xFF
SL_STATUS_OK: Final = 0x00000000

# Frame Control Low Byte bitmasks (UG100 §3, Table 3-2).
EZSP_FC_RESPONSE: Final = 0x80
EZSP_FC_NETWORK_INDEX_MASK: Final = 0x60
EZSP_FC_CALLBACK_TYPE_MASK: Final = 0x18
EZSP_FC_CALLBACK_PENDING: Final = 0x04
EZSP_FC_TRUNCATED: Final = 0x02
EZSP_FC_OVERFLOW: Final = 0x01
EZSP_FC_SLEEP_MODE_MASK: Final = 0x03

# Extended Frame Control High Byte bitmasks (UG100 §3, Table 3-8 & Table 3-11).
EZSP_FC_HI_SECURITY_ENABLED: Final = 0x80
EZSP_FC_HI_PADDING_ENABLED: Final = 0x40
EZSP_FC_HI_RESERVED_MASK: Final = 0x3C
EZSP_FC_HI_FORMAT_MASK: Final = 0x03
EZSP_FC_HI_FORMAT_V0: Final = 0x00
EZSP_FC_HI_FORMAT_V1: Final = 0x01

_VERSION_RSP_STRUCT: Final = struct.Struct("<BBH")
_SL_STATUS_STRUCT: Final = struct.Struct("<I")
_TOKEN_DATA_REQ_STRUCT: Final = struct.Struct("<II")
_SET_TOKEN_DATA_HDR_STRUCT: Final = struct.Struct("<III")
_EUI64_LEN: Final = 8


class EzspError(ValueError):
    """Base error for Silicon Labs UG100 EZSP wire framing and codecs."""


class EzspFrameError(EzspError):
    """Invalid or malformed EZSP wire frame or payload."""


class EzspCommandId(IntEnum):
    """EZSP frame/command IDs for probe, token, and bootloader control (UG100 / UG600 §4, §5, §13, §16)."""

    VERSION = 0x0000
    GET_MFG_TOKEN = 0x000B
    SET_MFG_TOKEN = 0x000C
    GET_EUI64 = 0x0026
    INVALID_COMMAND = 0x0058
    LAUNCH_STANDALONE_BOOTLOADER = 0x008F
    GET_VALUE = 0x00AA
    GET_TOKEN_DATA = 0x0102
    SET_TOKEN_DATA = 0x0103


class EzspStatus(IntEnum):
    """EZSP status codes (`sl_zigbee_ezsp_status_t` / `EzspStatus`, UG100 §3.3)."""

    SUCCESS = 0x00
    SPI_ERR_FATAL = 0x10
    ERROR_VERSION_NOT_SET = 0x30
    ERROR_INVALID_FRAME_ID = 0x31
    ERROR_WRONG_DIRECTION = 0x32
    ERROR_TRUNCATED = 0x33
    ERROR_OVERFLOW = 0x34
    ERROR_OUT_OF_MEMORY = 0x35
    ERROR_INVALID_VALUE = 0x36
    ERROR_INVALID_ID = 0x37
    ERROR_INVALID_CALL = 0x38
    ERROR_NO_RESPONSE = 0x39
    ERROR_COMMAND_TOO_LONG = 0x40
    ERROR_QUEUE_FULL = 0x41
    ERROR_COMMAND_FILTERED = 0x42
    ERROR_UNSUPPORTED_CONTROL = 0x49
    ERROR_UNSECURE_FRAME = 0x4A


class EzspBootloaderMode(IntEnum):
    """`launchStandaloneBootloader` (`0x008F`) mode parameter (UG100 §13).

    In EZSP v4-v13 this single-byte parameter is `uint8_t mode`
    (`STANDALONE_BOOTLOADER_NORMAL_MODE = 0x00`,
    `STANDALONE_BOOTLOADER_RECOVERY_MODE = 0x01`). In EZSP v14+ (SiSDK)
    UG100 §13 renamed the same byte to `bool enabled` (`0x00` = do nothing,
    `0x01` = launch standalone bootloader).
    """

    STANDALONE_BOOTLOADER_NORMAL_MODE = 0x00
    STANDALONE_BOOTLOADER_RECOVERY_MODE = 0x01


class EzspValueId(IntEnum):
    """EZSP value IDs (`sl_zigbee_ezsp_value_id_t` / `EzspValueId`, UG100 §3.3)."""

    VALUE_VERSION_INFO = 0x11


class EzspMfgTokenId(IntEnum):
    """EZSP manufacturing token IDs (`sl_zigbee_ezsp_mfg_token_id_t` / `EzspMfgTokenId`, UG100 §3.3)."""

    MFG_CUSTOM_VERSION = 0x00
    MFG_STRING = 0x01
    MFG_BOARD_NAME = 0x02
    MFG_MANUF_ID = 0x03
    MFG_PHY_CONFIG = 0x04
    MFG_BOOTLOAD_AES_KEY = 0x05
    MFG_ASH_CONFIG = 0x06
    MFG_EZSP_STORAGE = 0x07
    STACK_CAL_DATA = 0x08
    MFG_CBKE_DATA = 0x09
    MFG_INSTALLATION_CODE = 0x0A
    STACK_CAL_FILTER = 0x0B
    MFG_CUSTOM_EUI_64 = 0x0C
    MFG_CTUNE = 0x0D


class EzspNv3KeyId(IntEnum):
    """NVM3 / legacy SimEE creator token keys used with `getTokenData` / `setTokenData`."""

    CREATOR_STACK_RESTORED_EUI64 = 0x0000_E12A
    NVM3KEY_STACK_RESTORED_EUI64 = 0x0001_E12A


@dataclass(frozen=True, slots=True)
class EzspFrame:
    """Decoded EZSP legacy (v4-v7) or extended (v8+) wire frame (UG100 §3)."""

    seq: int
    frame_id: int
    payload: bytes
    is_response: bool
    extended: bool
    frame_control_lo: int
    frame_control_hi: int = 0
    overflow: bool = False
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class EzspVersionInfo:
    """Decoded `version` (`0x0000`) response payload (UG100 §4)."""

    protocol_version: int
    stack_type: int
    stack_version: int


def _require_uint8(value: SupportsInt, name: str) -> int:
    if isinstance(value, bool):
        raise EzspFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= 0xFF:
        raise EzspFrameError(f"{name} must fit in uint8, got {num}")

    return num


def _require_uint16(value: SupportsInt, name: str) -> int:
    if isinstance(value, bool):
        raise EzspFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= 0xFFFF:
        raise EzspFrameError(f"{name} must fit in uint16, got {num}")

    return num


def _require_uint32(value: SupportsInt, name: str) -> int:
    if isinstance(value, bool):
        raise EzspFrameError(f"{name} must be an integer, got bool")

    num = int(value)
    if not 0 <= num <= 0xFFFF_FFFF:
        raise EzspFrameError(f"{name} must fit in uint32, got {num}")

    return num


def _require_response(frame: EzspFrame, expected_id: EzspCommandId, name: str) -> None:
    if not frame.is_response:
        raise EzspFrameError(f"expected {name} response frame, got command frame (0x{frame.frame_id:04X})")
    if frame.frame_id != expected_id:
        raise EzspFrameError(
            f"expected {name} response (0x{int(expected_id):04X}), got frame_id 0x{frame.frame_id:04X}"
        )


def encode_ezsp_frame(
    frame_id: SupportsInt,
    payload: Buffer = b"",
    *,
    seq: SupportsInt = 0,
    extended: bool = False,
) -> bytes:
    """Encode an EZSP command frame in legacy (v4-v7) or extended (v8+) format (UG100 §3).

    Legacy (v4-v7) 3-byte header (UG100 §3 Figure 3-2):
        `[seq, fc_lo=0x00, cmd_id_u8, *payload]`

    Extended (v8+) 5-byte header (UG100 §3 Figure 3-1, Table 3-8, Table 3-11):
        `[seq, fc_lo=0x00, fc_hi=0x01, cmd_id_lo, cmd_id_hi, *payload]`
    """
    seq_byte = _require_uint8(seq, "seq")
    view = memoryview(payload).cast("B")

    if extended:
        cmd_id = _require_uint16(frame_id, "frame_id")
        header = bytes((seq_byte, 0x00, EZSP_FC_HI_FORMAT_V1, cmd_id & 0xFF, (cmd_id >> 8) & 0xFF))
    else:
        cmd_id = _require_uint8(frame_id, "frame_id")
        header = bytes((seq_byte, 0x00, cmd_id))

    return header + bytes(view)


def decode_ezsp_frame(data: Buffer, *, extended: bool | None = None) -> EzspFrame:
    """Decode an EZSP legacy (v4-v7) or extended (v8+) wire frame (UG100 §3).

    When `extended` is `None`, extended format is detected when the frame has at
    least 5 bytes and `fc_hi` carries format version 1 with zero reserved bits
    (`(data[2] & 0x3F) == 0x01`, UG100 §3 Table 3-8 & Table 3-11). Pass an
    explicit `extended=False` or `extended=True` once the EZSP protocol version
    has been negotiated via `version` (`0x0000`).
    """
    mv = memoryview(data).cast("B")
    if len(mv) < EZSP_LEGACY_HEADER_LEN:
        raise EzspFrameError(f"incomplete EZSP frame: need at least {EZSP_LEGACY_HEADER_LEN} bytes, have {len(mv)}")

    use_extended = (
        len(mv) >= EZSP_EXTENDED_HEADER_LEN
        and (mv[2] & (EZSP_FC_HI_RESERVED_MASK | EZSP_FC_HI_FORMAT_MASK)) == EZSP_FC_HI_FORMAT_V1
        if extended is None
        else extended
    )

    seq = mv[0]
    fc_lo = mv[1]
    is_response = bool(fc_lo & EZSP_FC_RESPONSE)
    overflow = bool(fc_lo & EZSP_FC_OVERFLOW) if is_response else False
    truncated = bool(fc_lo & EZSP_FC_TRUNCATED) if is_response else False

    if use_extended:
        if len(mv) < EZSP_EXTENDED_HEADER_LEN:
            raise EzspFrameError(
                f"incomplete extended EZSP frame: need at least {EZSP_EXTENDED_HEADER_LEN} bytes, have {len(mv)}"
            )
        fc_hi = mv[2]
        fmt_ver = fc_hi & EZSP_FC_HI_FORMAT_MASK
        if fmt_ver != EZSP_FC_HI_FORMAT_V1:
            raise EzspFrameError(f"unsupported extended EZSP frame format version {fmt_ver} in fc_hi 0x{fc_hi:02X}")
        frame_id = mv[3] | (mv[4] << 8)
        payload = bytes(mv[EZSP_EXTENDED_HEADER_LEN:])
    else:
        fc_hi = 0
        frame_id = mv[2]
        payload = bytes(mv[EZSP_LEGACY_HEADER_LEN:])

    return EzspFrame(
        seq=seq,
        frame_id=frame_id,
        payload=payload,
        is_response=is_response,
        extended=use_extended,
        frame_control_lo=fc_lo,
        frame_control_hi=fc_hi,
        overflow=overflow,
        truncated=truncated,
    )


def encode_version(
    desired_protocol_version: SupportsInt,
    *,
    seq: SupportsInt = 0,
    extended: bool = False,
) -> bytes:
    """Encode an EZSP `version` (`0x0000`) command (UG100 §3 Figure 3-2, §4).

    Initial version negotiation against an unknown NCP MUST use the legacy
    3-byte header (`extended=False`). If the NCP reports `protocol_version >= 8`,
    subsequent commands—including the confirming `version(protocol_version)`—use
    the extended 5-byte header (`extended=True`).
    """
    ver = _require_uint8(desired_protocol_version, "desired_protocol_version")
    return encode_ezsp_frame(EzspCommandId.VERSION, bytes((ver,)), seq=seq, extended=extended)


def decode_version_response(frame: EzspFrame) -> EzspVersionInfo:
    """Decode an EZSP `version` (`0x0000`) response payload (UG100 §4)."""
    _require_response(frame, EzspCommandId.VERSION, "version")
    if len(frame.payload) != _VERSION_RSP_STRUCT.size:
        raise EzspFrameError(
            f"version response payload must be {_VERSION_RSP_STRUCT.size} bytes, got {len(frame.payload)}"
        )

    protocol_version, stack_type, stack_version = _VERSION_RSP_STRUCT.unpack(frame.payload)
    return EzspVersionInfo(
        protocol_version=protocol_version,
        stack_type=stack_type,
        stack_version=stack_version,
    )


def encode_get_eui64(*, seq: SupportsInt = 0, extended: bool = True) -> bytes:
    """Encode an EZSP `getEui64` (`0x0026`) command (UG100 §5)."""
    return encode_ezsp_frame(EzspCommandId.GET_EUI64, b"", seq=seq, extended=extended)


def decode_get_eui64_response(frame: EzspFrame) -> bytes:
    """Decode an EZSP `getEui64` (`0x0026`) response into its 8-byte EUI-64 (UG100 §5)."""
    _require_response(frame, EzspCommandId.GET_EUI64, "getEui64")
    if len(frame.payload) != _EUI64_LEN:
        raise EzspFrameError(f"getEui64 response payload must be {_EUI64_LEN} bytes, got {len(frame.payload)}")

    return frame.payload


def encode_get_value(
    value_id: EzspValueId | SupportsInt,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
    protocol_version: int = 8,
    max_length: SupportsInt | None = None,
) -> bytes:
    """Encode an EZSP `getValue` (`0x00AA`) command (UG100 / UG600 §4).

    EZSP v4-v15 encodes `[valueId: u8]`. EZSP v16+ (UG600 §4) encodes
    `[valueId: u8, valueLength: u8]`, where `valueLength` defaults to `0xFF`
    (or an explicit `max_length` if provided).
    """
    vid = _require_uint8(value_id, "value_id")
    ver = _validate_protocol_version(protocol_version)
    if ver >= EZSP_GET_VALUE_LENGTH_PROTOCOL_VERSION or max_length is not None:
        length = _require_uint8(
            EZSP_GET_VALUE_DEFAULT_MAX_LENGTH if max_length is None else max_length,
            "max_length",
        )
        payload = bytes((vid, length))
    else:
        payload = bytes((vid,))
    return encode_ezsp_frame(EzspCommandId.GET_VALUE, payload, seq=seq, extended=extended)


def _validate_protocol_version(protocol_version: SupportsInt) -> int:
    if isinstance(protocol_version, bool):
        raise EzspFrameError(f"protocol_version must be an integer >= 4, got {protocol_version!r}")
    ver = int(protocol_version)
    if ver < 4:
        raise EzspFrameError(f"protocol_version must be >= 4, got {ver}")
    return ver


def decode_get_value_response(frame: EzspFrame, *, protocol_version: int = 8) -> tuple[int, bytes]:
    """Decode an EZSP `getValue` (`0x00AA`) response into `(status, value_bytes)` (UG100 §4).

    EZSP v4-v13 encodes a 1-byte `EzspStatus`; EZSP v14+ encodes a 4-byte LE `sl_status_t`.
    """
    _require_response(frame, EzspCommandId.GET_VALUE, "getValue")
    ver = _validate_protocol_version(protocol_version)

    if ver >= EZSP_SL_STATUS_PROTOCOL_VERSION:
        if len(frame.payload) < 5:
            raise EzspFrameError(f"getValue v14+ response payload must be at least 5 bytes, got {len(frame.payload)}")
        (status,) = _SL_STATUS_STRUCT.unpack_from(frame.payload, 0)
        value_len = frame.payload[4]
        value_bytes = frame.payload[5:]
    else:
        if len(frame.payload) < 2:
            raise EzspFrameError(f"getValue response payload must be at least 2 bytes, got {len(frame.payload)}")
        status = frame.payload[0]
        value_len = frame.payload[1]
        value_bytes = frame.payload[2:]

    if len(value_bytes) != value_len:
        raise EzspFrameError(
            f"getValue response length mismatch: header declares {value_len} bytes, got {len(value_bytes)}"
        )

    return status, value_bytes


def encode_launch_standalone_bootloader(
    mode: EzspBootloaderMode | SupportsInt = EzspBootloaderMode.STANDALONE_BOOTLOADER_RECOVERY_MODE,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
) -> bytes:
    """Encode an EZSP `launchStandaloneBootloader` (`0x008F`) command (UG100 §13)."""
    if isinstance(mode, bool):
        raise EzspFrameError(f"launchStandaloneBootloader mode must be 0 or 1, got {mode!r}")
    try:
        validated = EzspBootloaderMode(int(mode))
    except ValueError as err:
        raise EzspFrameError(f"launchStandaloneBootloader mode must be 0 or 1, got {mode!r}") from err

    return encode_ezsp_frame(
        EzspCommandId.LAUNCH_STANDALONE_BOOTLOADER,
        bytes((int(validated),)),
        seq=seq,
        extended=extended,
    )


def decode_launch_standalone_bootloader_response(frame: EzspFrame, *, protocol_version: int = 8) -> int:
    """Decode the status from a `launchStandaloneBootloader` (`0x008F`) response (UG100 §13).

    EZSP v4-v13 encodes a 1-byte `EzspStatus`. EZSP v14+ specifies a 4-byte LE `sl_status_t`,
    while real EmberZNet v14-v19 firmware continues to emit a 1-byte `EmberStatus`; both
    1-byte and 4-byte payloads are accepted for `protocol_version >= 14`.
    """
    _require_response(frame, EzspCommandId.LAUNCH_STANDALONE_BOOTLOADER, "launchStandaloneBootloader")
    ver = _validate_protocol_version(protocol_version)

    if ver >= EZSP_SL_STATUS_PROTOCOL_VERSION:
        if len(frame.payload) == 1:
            return frame.payload[0]
        if len(frame.payload) == 4:
            (status,) = _SL_STATUS_STRUCT.unpack(frame.payload)
            return int(status)
        raise EzspFrameError(
            f"launchStandaloneBootloader v14+ response payload must be 1 or 4 bytes, got {len(frame.payload)}"
        )

    if len(frame.payload) != 1:
        raise EzspFrameError(f"launchStandaloneBootloader response payload must be 1 byte, got {len(frame.payload)}")

    return frame.payload[0]


def encode_get_mfg_token(
    token_id: EzspMfgTokenId | SupportsInt,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
) -> bytes:
    """Encode an EZSP `getMfgToken` (`0x000B`) command (UG100 §5)."""
    tid = _require_uint8(token_id, "token_id")
    return encode_ezsp_frame(EzspCommandId.GET_MFG_TOKEN, bytes((tid,)), seq=seq, extended=extended)


def decode_get_mfg_token_response(frame: EzspFrame) -> bytes:
    """Decode an EZSP `getMfgToken` (`0x000B`) `LVBytes` response payload (UG100 §5)."""
    _require_response(frame, EzspCommandId.GET_MFG_TOKEN, "getMfgToken")
    if len(frame.payload) < 1:
        raise EzspFrameError(f"getMfgToken response payload must be at least 1 byte, got {len(frame.payload)}")

    token_len = frame.payload[0]
    token_bytes = frame.payload[1:]
    if len(token_bytes) != token_len:
        raise EzspFrameError(
            f"getMfgToken response length mismatch: header declares {token_len} bytes, got {len(token_bytes)}"
        )

    return token_bytes


def encode_set_mfg_token(
    token_id: EzspMfgTokenId | SupportsInt,
    token_data: Buffer,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
) -> bytes:
    """Encode an EZSP `setMfgToken` (`0x000C`) command (UG100 §5)."""
    tid = _require_uint8(token_id, "token_id")
    data = bytes(memoryview(token_data).cast("B"))
    if len(data) > 0xFF:
        raise EzspFrameError(f"setMfgToken token_data length must fit in uint8, got {len(data)}")

    return encode_ezsp_frame(
        EzspCommandId.SET_MFG_TOKEN,
        bytes((tid, len(data))) + data,
        seq=seq,
        extended=extended,
    )


def _decode_status_only_response(
    frame: EzspFrame,
    expected_id: EzspCommandId,
    name: str,
    protocol_version: int,
) -> int:
    _require_response(frame, expected_id, name)
    ver = _validate_protocol_version(protocol_version)

    if ver >= EZSP_SL_STATUS_PROTOCOL_VERSION:
        if len(frame.payload) != _SL_STATUS_STRUCT.size:
            raise EzspFrameError(
                f"{name} v14+ response payload must be {_SL_STATUS_STRUCT.size} bytes, got {len(frame.payload)}"
            )
        (status,) = _SL_STATUS_STRUCT.unpack(frame.payload)
        return int(status)

    if len(frame.payload) != 1:
        raise EzspFrameError(f"{name} response payload must be 1 byte, got {len(frame.payload)}")

    return frame.payload[0]


def decode_set_mfg_token_response(frame: EzspFrame, *, protocol_version: int = 8) -> int:
    """Decode the status from a `setMfgToken` (`0x000C`) response (UG100 §5).

    EZSP v4-v13 encodes a 1-byte `EmberStatus`; EZSP v14+ encodes a 4-byte LE `sl_status_t`.
    """
    return _decode_status_only_response(frame, EzspCommandId.SET_MFG_TOKEN, "setMfgToken", protocol_version)


def encode_get_token_data(
    token: EzspNv3KeyId | SupportsInt,
    index: SupportsInt = 0,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
) -> bytes:
    """Encode an EZSP `getTokenData` (`0x0102`) command (UG600 §16)."""
    tok = _require_uint32(token, "token")
    idx = _require_uint32(index, "index")
    return encode_ezsp_frame(
        EzspCommandId.GET_TOKEN_DATA,
        _TOKEN_DATA_REQ_STRUCT.pack(tok, idx),
        seq=seq,
        extended=extended,
    )


def decode_get_token_data_response(frame: EzspFrame, *, protocol_version: int = 8) -> tuple[int, bytes]:
    """Decode an EZSP `getTokenData` (`0x0102`) response into `(status, token_data)` (UG600 §16).

    EZSP v4-v13 encodes a 1-byte `EmberStatus`; EZSP v14+ encodes a 4-byte LE `sl_status_t`.
    When `status == 0`, an `LVBytes32` (`<I` length + exact matching bytes) payload is required.
    When `status != 0`, trailing token data may be omitted (returning `(status, b"")`) or
    present as a valid `LVBytes32` payload.
    """
    _require_response(frame, EzspCommandId.GET_TOKEN_DATA, "getTokenData")
    ver = _validate_protocol_version(protocol_version)

    if ver >= EZSP_SL_STATUS_PROTOCOL_VERSION:
        if len(frame.payload) < _SL_STATUS_STRUCT.size:
            raise EzspFrameError(
                f"getTokenData v14+ response payload must be at least {_SL_STATUS_STRUCT.size} bytes, "
                f"got {len(frame.payload)}"
            )
        (status_u32,) = _SL_STATUS_STRUCT.unpack_from(frame.payload, 0)
        status = int(status_u32)
        rest = frame.payload[_SL_STATUS_STRUCT.size :]
    else:
        if len(frame.payload) < 1:
            raise EzspFrameError(f"getTokenData response payload must be at least 1 byte, got {len(frame.payload)}")
        status = frame.payload[0]
        rest = frame.payload[1:]

    if not rest:
        if status != 0:
            return status, b""
        raise EzspFrameError("getTokenData response payload missing LVBytes32 token data")

    if len(rest) < _SL_STATUS_STRUCT.size:
        raise EzspFrameError(
            f"getTokenData response LVBytes32 length header must be {_SL_STATUS_STRUCT.size} bytes, got {len(rest)}"
        )

    (data_len,) = _SL_STATUS_STRUCT.unpack_from(rest, 0)
    token_bytes = rest[_SL_STATUS_STRUCT.size :]
    if len(token_bytes) != data_len:
        raise EzspFrameError(
            f"getTokenData response length mismatch: header declares {data_len} bytes, got {len(token_bytes)}"
        )

    return status, token_bytes


def encode_set_token_data(
    token: EzspNv3KeyId | SupportsInt,
    index: SupportsInt,
    token_data: Buffer,
    *,
    seq: SupportsInt = 0,
    extended: bool = True,
) -> bytes:
    """Encode an EZSP `setTokenData` (`0x0103`) command (UG600 §16)."""
    tok = _require_uint32(token, "token")
    idx = _require_uint32(index, "index")
    data = bytes(memoryview(token_data).cast("B"))
    if len(data) > 0xFFFF_FFFF:
        raise EzspFrameError(f"setTokenData token_data length must fit in uint32, got {len(data)}")

    return encode_ezsp_frame(
        EzspCommandId.SET_TOKEN_DATA,
        _SET_TOKEN_DATA_HDR_STRUCT.pack(tok, idx, len(data)) + data,
        seq=seq,
        extended=extended,
    )


def decode_set_token_data_response(frame: EzspFrame, *, protocol_version: int = 8) -> int:
    """Decode the status from a `setTokenData` (`0x0103`) response (UG600 §16).

    EZSP v4-v13 encodes a 1-byte `EmberStatus`; EZSP v14+ encodes a 4-byte LE `sl_status_t`.
    """
    return _decode_status_only_response(frame, EzspCommandId.SET_TOKEN_DATA, "setTokenData", protocol_version)
