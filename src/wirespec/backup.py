# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""ZeroStack fast coordinator backup wire codecs (`SYS_ZS_BACKUP_EXPORT` `0x21 0x70`)
and Open Coordinator Backup v1 (`coordinator_backup.json`) conversion."""

from __future__ import annotations

import struct
from collections.abc import Buffer, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum
from typing import Final, SupportsInt

from .mt import (
    MtError,
    MtFrame,
    MtFrameError,
    MtSubsystem,
    MtSysCommand,
    MtType,
    encode_mt_frame,
    mt_cmd0,
)

__all__ = [
    "BACKUP_EXPORT_DONE",
    "BACKUP_STATUS_STALE",
    "BACKUP_STATUS_UNINIT",
    "OPEN_COORDINATOR_BACKUP_FORMAT",
    "OPEN_COORDINATOR_BACKUP_VERSION",
    "BackupCountersRecord",
    "BackupDevice",
    "BackupExportChunk",
    "BackupExportStatusError",
    "BackupHeaderRecord",
    "BackupLinkKey",
    "BackupNibRecord",
    "BackupNodeRecord",
    "BackupNwkKeyRecord",
    "BackupRecord",
    "BackupRecordKind",
    "BackupTclkSeedRecord",
    "BackupWireError",
    "CoordinatorBackup",
    "backup_to_open_coordinator_json",
    "decode_backup_export_srsp",
    "decode_backup_records",
    "derive_tclk_key",
    "encode_backup_export_req",
    "encode_backup_record",
    "records_to_backup",
]

BACKUP_EXPORT_DONE: Final = 0xFFFF
BACKUP_STATUS_UNINIT: Final = 0x09
BACKUP_STATUS_STALE: Final = 0xB0

OPEN_COORDINATOR_BACKUP_FORMAT: Final = "zigpy/open-coordinator-backup"
OPEN_COORDINATOR_BACKUP_VERSION: Final = 1

_EXPORT_REQ_STRUCT: Final = struct.Struct("<HH")
_EXPORT_SRSP_STRUCT: Final = struct.Struct("<BHH")
_HDR_REC_STRUCT: Final = struct.Struct("<BHHQI")
_NIB_REC_STRUCT: Final = struct.Struct("<HQBBHBI")
_COUNTERS_REC_STRUCT: Final = struct.Struct("<II")
_NODE_REC_STRUCT: Final = struct.Struct("<QHBBII")


class BackupWireError(MtError):
    """Malformed ZeroStack fast-backup frame, TLV record, or backup JSON."""


class BackupExportStatusError(BackupWireError):
    """Non-zero status returned by `SYS_ZS_BACKUP_EXPORT` (`0x61 0x70`)."""

    def __init__(self, status: int, generation: int) -> None:
        self.status = status
        self.generation = generation
        super().__init__(f"SYS_ZS_BACKUP_EXPORT failed with status 0x{status:02X} (generation={generation})")


class BackupRecordKind(IntEnum):
    """ZeroStack `SYS_ZS_BACKUP_EXPORT` / `IMPORT` TLV record tags."""

    HEADER = 0x01
    NIB = 0x02
    NWK_KEY = 0x03
    COUNTERS = 0x04
    TCLK_SEED = 0x05
    NODE = 0x10


@dataclass(frozen=True, slots=True)
class BackupExportChunk:
    """Decoded `SYS_ZS_BACKUP_EXPORT` (`0x61 0x70`) SRSP chunk."""

    status: int
    generation: int
    next_cursor: int
    payload: bytes

    @property
    def is_done(self) -> bool:
        return self.next_cursor == BACKUP_EXPORT_DONE


@dataclass(frozen=True, slots=True)
class BackupHeaderRecord:
    """TLV `0x01` coordinator header record."""

    capacity: int
    count: int
    ieee: int
    revision: int


@dataclass(frozen=True, slots=True)
class BackupNibRecord:
    """TLV `0x02` network information base (NIB) record."""

    pan_id: int
    extended_pan_id: int
    channel: int
    nwk_update_id: int
    nwk_addr: int
    security_level: int
    channel_mask: int


@dataclass(frozen=True, slots=True)
class BackupNwkKeyRecord:
    """TLV `0x03` active (and optional alternate) network key record."""

    sequence_number: int
    key: bytes
    alt_sequence_number: int | None = None
    alt_key: bytes | None = None


@dataclass(frozen=True, slots=True)
class BackupCountersRecord:
    """TLV `0x04` outgoing NWK and APS frame counters."""

    nwk_frame_counter: int
    aps_tx_counter: int


@dataclass(frozen=True, slots=True)
class BackupTclkSeedRecord:
    """TLV `0x05` 16-byte Z-Stack TCLK derivation seed."""

    seed: bytes


@dataclass(frozen=True, slots=True)
class BackupNodeRecord:
    """TLV `0x10` per-device neighbor/security record."""

    ieee: int
    nwk_addr: int
    relationship: int
    key_state: int
    capabilities: int
    aps_rx_counter: int
    nwk_rx_counter: int
    derived_key_shift: int | None = None
    explicit_key: bytes | None = None


type BackupRecord = (
    BackupHeaderRecord
    | BackupNibRecord
    | BackupNwkKeyRecord
    | BackupCountersRecord
    | BackupTclkSeedRecord
    | BackupNodeRecord
)


@dataclass(frozen=True, slots=True)
class BackupLinkKey:
    """Per-device APS Trust Center link key and counters."""

    key: bytes
    rx_counter: int = 0
    tx_counter: int = 0


@dataclass(frozen=True, slots=True)
class BackupDevice:
    """Normalized device entry in a coordinator backup."""

    ieee: int
    nwk_addr: int | None
    is_child: bool = False
    link_key: BackupLinkKey | None = None


@dataclass(frozen=True, slots=True)
class CoordinatorBackup:
    """Normalized Zigbee coordinator backup convertible to/from `coordinator_backup.json`."""

    coordinator_ieee: int
    pan_id: int
    extended_pan_id: int
    channel: int
    channel_mask: tuple[int, ...]
    nwk_update_id: int
    security_level: int
    network_key: bytes
    key_sequence_number: int
    frame_counter: int
    devices: tuple[BackupDevice, ...] = ()
    tclk_seed: bytes | None = None


def _check_uint(value: int, max_value: int, name: str) -> int:
    if isinstance(value, bool) or not 0 <= value <= max_value:
        raise BackupWireError(f"{name} out of range (0..{max_value}): {value!r}")
    return value


def derive_tclk_key(seed: Buffer, ieee: int, shift: int) -> bytes:
    """Derive a 16-byte Z-Stack Trust Center link key from `tclk_seed`, `ieee`, and `shift`."""
    seed_bytes = bytes(seed)
    if len(seed_bytes) != 16:
        raise BackupWireError(f"TCLK seed must be 16 bytes, got {len(seed_bytes)}")
    ieee_val = _check_uint(ieee, 0xFFFF_FFFF_FFFF_FFFF, "ieee")
    shift_val = _check_uint(shift, 15, "shift")
    ieee_le = ieee_val.to_bytes(8, "little")
    return bytes(seed_bytes[(i + shift_val) % 16] ^ ieee_le[i % 8] for i in range(16))


def encode_backup_export_req(cursor: SupportsInt = 0, generation: SupportsInt = 0) -> bytes:
    """Encode a `SYS_ZS_BACKUP_EXPORT` SREQ frame (`0x21 0x70`, `[cursor: u16 LE, gen: u16 LE]`)."""
    if isinstance(cursor, bool) or isinstance(generation, bool):
        raise MtFrameError("SYS_ZS_BACKUP_EXPORT cursor and generation must be integers, not bool")
    cur = int(cursor)
    gen = int(generation)
    if not 0 <= cur <= 0xFFFF or not 0 <= gen <= 0xFFFF:
        raise MtFrameError(f"SYS_ZS_BACKUP_EXPORT cursor/generation out of u16 range: ({cur}, {gen})")
    return encode_mt_frame(
        mt_cmd0(MtType.SREQ, MtSubsystem.SYS),
        MtSysCommand.ZS_BACKUP_EXPORT,
        _EXPORT_REQ_STRUCT.pack(cur, gen),
    )


def decode_backup_export_srsp(frame: MtFrame, *, cursor: SupportsInt = 0) -> BackupExportChunk:
    """Decode a `SYS_ZS_BACKUP_EXPORT` SRSP (`0x61 0x70`, `[status, gen: u16, next: u16, records...]`)."""
    expected_cmd0 = mt_cmd0(MtType.SRSP, MtSubsystem.SYS)
    if frame.cmd0 != expected_cmd0 or frame.cmd1 != MtSysCommand.ZS_BACKUP_EXPORT:
        raise MtFrameError(f"expected SYS_ZS_BACKUP_EXPORT SRSP (0x61 0x70), got 0x{frame.cmd0:02X} 0x{frame.cmd1:02X}")
    if len(frame.payload) < _EXPORT_SRSP_STRUCT.size:
        raise MtFrameError(
            f"SYS_ZS_BACKUP_EXPORT SRSP must be at least {_EXPORT_SRSP_STRUCT.size} bytes, got {len(frame.payload)}"
        )
    if isinstance(cursor, bool):
        raise BackupWireError(f"cursor must be an integer, not bool: {cursor!r}")
    cur = _check_uint(int(cursor), 0xFFFF, "cursor")
    status, generation, next_cursor = _EXPORT_SRSP_STRUCT.unpack_from(frame.payload, 0)
    if status != 0:
        raise BackupExportStatusError(status=status, generation=generation)
    payload = frame.payload[_EXPORT_SRSP_STRUCT.size :]
    if cur == 0 and not payload:
        raise BackupWireError("SYS_ZS_BACKUP_EXPORT cursor 0 reply has empty record payload")
    return BackupExportChunk(
        status=status,
        generation=generation,
        next_cursor=next_cursor,
        payload=payload,
    )


def encode_backup_record(record: BackupRecord) -> bytes:
    """Encode a single ZeroStack fast-backup TLV record (`[kind: u8, len: u8, value...]`)."""
    if isinstance(record, BackupHeaderRecord):
        kind = BackupRecordKind.HEADER
        val = _HDR_REC_STRUCT.pack(
            1,
            _check_uint(record.capacity, 0xFFFF, "header.capacity"),
            _check_uint(record.count, 0xFFFF, "header.count"),
            _check_uint(record.ieee, 0xFFFF_FFFF_FFFF_FFFF, "header.ieee"),
            _check_uint(record.revision, 0xFFFF_FFFF, "header.revision"),
        )
    elif isinstance(record, BackupNibRecord):
        kind = BackupRecordKind.NIB
        val = _NIB_REC_STRUCT.pack(
            _check_uint(record.pan_id, 0xFFFF, "nib.pan_id"),
            _check_uint(record.extended_pan_id, 0xFFFF_FFFF_FFFF_FFFF, "nib.extended_pan_id"),
            _check_uint(record.channel, 0xFF, "nib.channel"),
            _check_uint(record.nwk_update_id, 0xFF, "nib.nwk_update_id"),
            _check_uint(record.nwk_addr, 0xFFFF, "nib.nwk_addr"),
            _check_uint(record.security_level, 0xFF, "nib.security_level"),
            _check_uint(record.channel_mask, 0xFFFF_FFFF, "nib.channel_mask"),
        )
    elif isinstance(record, BackupNwkKeyRecord):
        kind = BackupRecordKind.NWK_KEY
        seq = _check_uint(record.sequence_number, 0xFF, "nwk_key.sequence_number")
        if len(record.key) != 16:
            raise BackupWireError(f"NWK key must be 16 bytes, got {len(record.key)}")
        if record.alt_key is None and record.alt_sequence_number is None:
            val = bytes((seq,)) + record.key + b"\xff"
        elif record.alt_key is not None and record.alt_sequence_number is not None:
            alt_seq = _check_uint(record.alt_sequence_number, 0xFE, "nwk_key.alt_sequence_number")
            if len(record.alt_key) != 16:
                raise BackupWireError(f"alternate NWK key must be 16 bytes, got {len(record.alt_key)}")
            val = bytes((seq,)) + record.key + bytes((alt_seq,)) + record.alt_key
        else:
            raise BackupWireError("nwk_key alt_key and alt_sequence_number must both be set or both None")
    elif isinstance(record, BackupCountersRecord):
        kind = BackupRecordKind.COUNTERS
        val = _COUNTERS_REC_STRUCT.pack(
            _check_uint(record.nwk_frame_counter, 0xFFFF_FFFF, "counters.nwk_frame_counter"),
            _check_uint(record.aps_tx_counter, 0xFFFF_FFFF, "counters.aps_tx_counter"),
        )
    elif isinstance(record, BackupTclkSeedRecord):
        kind = BackupRecordKind.TCLK_SEED
        if len(record.seed) != 16:
            raise BackupWireError(f"TCLK seed must be 16 bytes, got {len(record.seed)}")
        val = record.seed
    else:
        kind = BackupRecordKind.NODE
        ieee = _check_uint(record.ieee, 0xFFFF_FFFF_FFFF_FFFF, "node.ieee")
        nwk_addr = _check_uint(record.nwk_addr, 0xFFFF, "node.nwk_addr")
        relationship = _check_uint(record.relationship, 5, "node.relationship")
        key_state = _check_uint(record.key_state, 4, "node.key_state")
        capabilities = _check_uint(record.capabilities, 0xFF, "node.capabilities")
        aps_rx_counter = _check_uint(record.aps_rx_counter, 0xFFFF_FFFF, "node.aps_rx_counter")
        nwk_rx_counter = _check_uint(record.nwk_rx_counter, 0xFFFF_FFFF, "node.nwk_rx_counter")
        if record.explicit_key is not None and record.derived_key_shift is not None:
            raise BackupWireError("node record cannot carry both explicit_key and derived_key_shift")
        if record.explicit_key is not None:
            if len(record.explicit_key) != 16:
                raise BackupWireError(f"explicit node key must be 16 bytes, got {len(record.explicit_key)}")
            key_flag = 0x40
            key_tail = record.explicit_key
        elif record.derived_key_shift is not None:
            shift = _check_uint(record.derived_key_shift, 15, "node.derived_key_shift")
            key_flag = 0x80
            key_tail = bytes((shift,))
        else:
            key_flag = 0x00
            key_tail = b""
        flags = key_flag | (key_state << 3) | relationship
        val = (
            _NODE_REC_STRUCT.pack(
                ieee,
                nwk_addr,
                flags,
                capabilities,
                aps_rx_counter,
                nwk_rx_counter,
            )
            + key_tail
        )

    return bytes((int(kind), len(val))) + val


def _decode_one_record(kind: int, v: bytes) -> BackupRecord:
    n = len(v)
    if kind == BackupRecordKind.HEADER and n == 17 and v[0] == 1:
        _, capacity, count, ieee, revision = _HDR_REC_STRUCT.unpack(v)
        return BackupHeaderRecord(capacity=capacity, count=count, ieee=ieee, revision=revision)
    if kind == BackupRecordKind.NIB and n == 19:
        pan_id, ext, channel, update_id, nwk, level, channels = _NIB_REC_STRUCT.unpack(v)
        return BackupNibRecord(
            pan_id=pan_id,
            extended_pan_id=ext,
            channel=channel,
            nwk_update_id=update_id,
            nwk_addr=nwk,
            security_level=level,
            channel_mask=channels,
        )
    if kind == BackupRecordKind.NWK_KEY and n == 18 and v[17] == 0xFF:
        return BackupNwkKeyRecord(sequence_number=v[0], key=v[1:17])
    if kind == BackupRecordKind.NWK_KEY and n == 34 and v[17] != 0xFF:
        return BackupNwkKeyRecord(
            sequence_number=v[0],
            key=v[1:17],
            alt_sequence_number=v[17],
            alt_key=v[18:34],
        )
    if kind == BackupRecordKind.COUNTERS and n == 8:
        nwk_fc, aps_tx = _COUNTERS_REC_STRUCT.unpack(v)
        return BackupCountersRecord(nwk_frame_counter=nwk_fc, aps_tx_counter=aps_tx)
    if kind == BackupRecordKind.TCLK_SEED and n == 16:
        return BackupTclkSeedRecord(seed=v)
    if kind == BackupRecordKind.NODE and n >= 20:
        ieee, nwk, flags, caps, aps_rx, nwk_rx = _NODE_REC_STRUCT.unpack_from(v, 0)
        key_mode = flags & 0xC0
        relationship = flags & 0x07
        key_state = (flags >> 3) & 0x07
        if relationship > 5 or key_state > 4:
            raise BackupWireError(f"malformed backup node flags: rel={relationship} key_state={key_state}")
        derived_shift: int | None = None
        explicit_key: bytes | None = None
        if key_mode == 0x00 and n == 20:
            pass
        elif key_mode == 0x80 and n == 21 and v[20] < 16:
            derived_shift = v[20]
        elif key_mode == 0x40 and n == 36:
            explicit_key = v[20:36]
        else:
            raise BackupWireError(f"malformed backup node record of {n} bytes (key_mode=0x{key_mode:02X})")
        return BackupNodeRecord(
            ieee=ieee,
            nwk_addr=nwk,
            relationship=relationship,
            key_state=key_state,
            capabilities=caps,
            aps_rx_counter=aps_rx,
            nwk_rx_counter=nwk_rx,
            derived_key_shift=derived_shift,
            explicit_key=explicit_key,
        )
    raise BackupWireError(f"malformed backup record 0x{kind:02X} of {n} bytes")


def decode_backup_records(data: Buffer) -> list[BackupRecord]:
    """Decode concatenated `SYS_ZS_BACKUP_EXPORT` TLV records from one or more chunks."""
    raw = bytes(data)
    records: list[BackupRecord] = []
    pos = 0
    total = len(raw)
    while pos < total:
        if pos + 2 > total:
            raise BackupWireError("trailing byte after backup records")
        kind = raw[pos]
        length = raw[pos + 1]
        pos += 2
        if pos + length > total:
            raise BackupWireError(f"truncated backup record 0x{kind:02X}: need {length} bytes, have {total - pos}")
        records.append(_decode_one_record(kind, raw[pos : pos + length]))
        pos += length
    return records


def _channel_mask_to_list(mask: int, active_channel: int) -> tuple[int, ...]:
    channels = [ch for ch in range(11, 27) if mask & (1 << ch)]
    if active_channel not in channels and 11 <= active_channel <= 26:
        channels.append(active_channel)
        channels.sort()
    return tuple(channels)


def records_to_backup(records: Sequence[BackupRecord]) -> CoordinatorBackup:
    """Assemble decoded `SYS_ZS_BACKUP_EXPORT` TLV records into a `CoordinatorBackup`."""
    header: BackupHeaderRecord | None = None
    nib: BackupNibRecord | None = None
    nwk_key: BackupNwkKeyRecord | None = None
    counters: BackupCountersRecord | None = None
    tclk_seed: bytes | None = None
    seen_tclk_seed = False
    nodes: list[BackupNodeRecord] = []

    for rec in records:
        if isinstance(rec, BackupHeaderRecord):
            if header is not None:
                raise BackupWireError("duplicate HEADER record in backup export")
            header = rec
        elif isinstance(rec, BackupNibRecord):
            if nib is not None:
                raise BackupWireError("duplicate NIB record in backup export")
            nib = rec
        elif isinstance(rec, BackupNwkKeyRecord):
            if nwk_key is not None:
                raise BackupWireError("duplicate NWK_KEY record in backup export")
            nwk_key = rec
        elif isinstance(rec, BackupCountersRecord):
            if counters is not None:
                raise BackupWireError("duplicate COUNTERS record in backup export")
            counters = rec
        elif isinstance(rec, BackupTclkSeedRecord):
            if seen_tclk_seed:
                raise BackupWireError("duplicate TCLK_SEED record in backup export")
            seen_tclk_seed = True
            tclk_seed = rec.seed if any(rec.seed) else None
        else:
            nodes.append(rec)

    if header is None:
        raise BackupWireError("backup export lacks HEADER record")
    if nib is None:
        raise BackupWireError("backup export lacks NIB record")
    if nib.nwk_addr != 0:
        raise BackupWireError(f"radio is not coordinator (nwk_addr=0x{nib.nwk_addr:04X})")
    if nwk_key is None:
        raise BackupWireError("backup export lacks NWK_KEY record")
    if counters is None:
        raise BackupWireError("backup export lacks COUNTERS record")

    devices: list[BackupDevice] = []
    for node in nodes:
        if node.ieee == header.ieee:
            continue
        resolved_key: bytes | None
        if node.explicit_key is not None:
            resolved_key = node.explicit_key
        elif node.derived_key_shift is not None:
            if tclk_seed is None or node.key_state == 0:
                raise BackupWireError(f"node 0x{node.ieee:016x} has derived key without TCLK seed or valid key_state")
            resolved_key = derive_tclk_key(tclk_seed, node.ieee, node.derived_key_shift)
        else:
            resolved_key = None

        nwk = node.nwk_addr if 0 < node.nwk_addr < 0xFFF8 else None
        is_child = node.relationship == 1 or (node.relationship == 4 and nwk is None)
        link_key = (
            BackupLinkKey(
                key=resolved_key,
                rx_counter=node.aps_rx_counter,
                tx_counter=counters.aps_tx_counter,
            )
            if resolved_key is not None
            else None
        )
        devices.append(BackupDevice(ieee=node.ieee, nwk_addr=nwk, is_child=is_child, link_key=link_key))

    if len(devices) != header.count:
        raise BackupWireError(f"backup NODE count mismatch: header claims {header.count}, got {len(devices)}")

    return CoordinatorBackup(
        coordinator_ieee=header.ieee,
        pan_id=nib.pan_id,
        extended_pan_id=nib.extended_pan_id,
        channel=nib.channel,
        channel_mask=_channel_mask_to_list(nib.channel_mask, nib.channel),
        nwk_update_id=nib.nwk_update_id,
        security_level=nib.security_level,
        network_key=nwk_key.key,
        key_sequence_number=nwk_key.sequence_number,
        frame_counter=counters.nwk_frame_counter,
        devices=tuple(devices),
        tclk_seed=tclk_seed,
    )


def backup_to_open_coordinator_json(
    backup: CoordinatorBackup,
    *,
    source: str = "wirespec",
    date: datetime | None = None,
    counter_margin: int = 0,
) -> dict[str, object]:
    """Serialize a `CoordinatorBackup` to Open Coordinator Backup v1 (`coordinator_backup.json`) dict."""
    if isinstance(counter_margin, bool) or counter_margin < 0:
        raise BackupWireError(f"counter_margin must be a non-negative integer, got {counter_margin!r}")
    now = (date or datetime.now(UTC)).astimezone(UTC)
    fc = min(0xFFFF_FFFF, backup.frame_counter + counter_margin)

    devices_json: list[dict[str, object]] = []
    for dev in backup.devices:
        entry: dict[str, object] = {
            "nwk_address": f"{dev.nwk_addr:04x}" if dev.nwk_addr is not None else None,
            "ieee_address": f"{dev.ieee:016x}",
            "is_child": dev.is_child,
        }
        if dev.link_key is not None:
            entry["link_key"] = {
                "key": dev.link_key.key.hex(),
                "rx_counter": dev.link_key.rx_counter,
                "tx_counter": dev.link_key.tx_counter,
            }
        devices_json.append(entry)

    return {
        "metadata": {
            "format": OPEN_COORDINATOR_BACKUP_FORMAT,
            "version": OPEN_COORDINATOR_BACKUP_VERSION,
            "source": source,
            "internal": {
                "date": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            },
        },
        "stack_specific": ({"zstack": {"tclk_seed": backup.tclk_seed.hex()}} if backup.tclk_seed is not None else {}),
        "coordinator_ieee": f"{backup.coordinator_ieee:016x}",
        "pan_id": f"{backup.pan_id:04x}",
        "extended_pan_id": f"{backup.extended_pan_id:016x}",
        "nwk_update_id": backup.nwk_update_id,
        "security_level": backup.security_level,
        "channel": backup.channel,
        "channel_mask": list(backup.channel_mask),
        "network_key": {
            "key": backup.network_key.hex(),
            "sequence_number": backup.key_sequence_number,
            "frame_counter": fc,
        },
        "devices": devices_json,
    }
