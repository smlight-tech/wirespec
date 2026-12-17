# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

import wirespec
from wirespec import backup, mt, runtime

# ---------------------------------------------------------------------------
# Firmware golden vectors captured directly from ZeroStack `SYS_ZS_BACKUP_EXPORT`
# (`0x21 0x70` -> `0x61 0x70` SRSP) in `zerostack` `dev` (`7581515f`).
# ---------------------------------------------------------------------------

# Source: zerostack/crates/zerostack-nwk-aps/src/znp/backup.rs:4551
# (`golden_backup_archetypes_round_trip_across_reset_and_preserve_used_ami_alignment`)
# Multi-chunk export: HEADER, NIB, 18B NWK_KEY (no alt), COUNTERS, TCLK_SEED,
# and 6 NODE records covering all three key modes (derived, none, explicit).
_FW_ARCHETYPE_CHUNK0_PAYLOAD = bytes.fromhex(
    "00 07 00 06 00"  # status=0x00, generation=7, next_cursor=6
    # TLV 0x01 HEADER (17 B): ver=1, cap=8, count=6, ieee=0x00124b0000c0ffee, rev=20261116 (0x013528fc)
    "01 11 01 08 00 06 00 ee ff c0 00 00 4b 12 00 fc 28 35 01"
    # TLV 0x02 NIB (19 B): pan=0x1a62, epid=0xddccbbaa88776655, ch=20, upd=2, nwk=0x0000, sec=5, mask=1<<20
    "02 13 62 1a 55 66 77 88 aa bb cc dd 14 02 00 00 05 00 00 10 00"
    # TLV 0x03 NWK_KEY (18 B): seq=0, key=0x5a*16, alt_seq=0xff (no alternate)
    "03 12 00 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a ff"
    # TLV 0x04 COUNTERS (8 B): nwk_fc=271336 (0x000423e8), aps_tx=24626 (0x00006032)
    "04 08 e8 23 04 00 32 60 00 00"
    # TLV 0x05 TCLK_SEED (16 B): 10 21 32 43 54 65 76 87 98 a9 ba cb dc ed fe 0f
    "05 10 10 21 32 43 54 65 76 87 98 a9 ba cb dc ed fe 0f"
    # TLV 0x10 NODE #1 (21 B, derived): ieee=0x00124b0000000101, nwk=0x1a01,
    #   flags=0x99 (DERIVED=0x80 | key_state=3<<3 | rel=1), caps=0x00, aps_rx=11, nwk_rx=0, shift=3
    "10 15 01 01 00 00 00 4b 12 00 01 1a 99 00 0b 00 00 00 00 00 00 00 03"
    # TLV 0x10 NODE #2 (20 B, none): ieee=0x00124b0000000102, nwk=0x1a02,
    #   flags=0x01 (NONE=0x00 | key_state=0<<3 | rel=1), caps=0x00, aps_rx=0, nwk_rx=0
    "10 14 02 01 00 00 00 4b 12 00 02 1a 01 00 00 00 00 00 00 00 00 00"
    # TLV 0x10 NODE #3 (20 B, none): ieee=0x54ef441001305d89, nwk=0x76ff,
    #   flags=0x03 (NONE=0x00 | key_state=0<<3 | rel=3), caps=0x00, aps_rx=0, nwk_rx=0
    "10 14 89 5d 30 01 10 44 ef 54 ff 76 03 00 00 00 00 00 00 00 00 00"
    # TLV 0x10 NODE #4 (36 B, explicit): ieee=0x00124b0000000103, nwk=0x3344,
    #   flags=0x5b (KEY=0x40 | key_state=3<<3 | rel=3), caps=0x00, aps_rx=22, nwk_rx=0, key=0xa3*16
    "10 24 03 01 00 00 00 4b 12 00 44 33 5b 00 16 00 00 00 00 00 00 00"
    "a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3 a3"
    # TLV 0x10 NODE #5 (36 B, explicit): ieee=0x00124b0000000105, nwk=0xfffe,
    #   flags=0x5b (KEY=0x40 | key_state=3<<3 | rel=3), caps=0x00, aps_rx=33, nwk_rx=0, key=0xe5*16
    "10 24 05 01 00 00 00 4b 12 00 fe ff 5b 00 21 00 00 00 00 00 00 00"
    "e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5 e5"
)

_FW_ARCHETYPE_CHUNK1_PAYLOAD = bytes.fromhex(
    "00 07 00 ff ff"  # status=0x00, generation=7, next_cursor=0xFFFF (done)
    # TLV 0x10 NODE #6 (21 B, derived): ieee=0x00124b0000000106, nwk=0xfffe,
    #   flags=0x9c (DERIVED=0x80 | key_state=3<<3 | rel=4), caps=0x00, aps_rx=44, nwk_rx=0, shift=7
    "10 15 06 01 00 00 00 4b 12 00 fe ff 9c 00 2c 00 00 00 00 00 00 00 07"
)

# Source: zerostack/crates/zerostack-nwk-aps/src/znp/backup.rs:18964
# (`backup_import_busy_guards_export_topology_util_app_cnf_and_group_cmds`)
# Single-chunk export carrying the 34-byte NWK_KEY form (active + alternate key).
_FW_ALT_KEY_CHUNK0_PAYLOAD = bytes.fromhex(
    "00 05 00 ff ff"  # status=0x00, generation=5, next_cursor=0xFFFF (done)
    # TLV 0x01 HEADER (17 B): ver=1, cap=16, count=1, ieee=0x00124b0000f80003, rev=20261215 (0x0135295f)
    "01 11 01 10 00 01 00 03 00 f8 00 00 4b 12 00 5f 29 35 01"
    # TLV 0x02 NIB (19 B): pan=0x1a62, epid=0x1122334455667788, ch=15, upd=0, nwk=0x0000, sec=5, mask=1<<15
    "02 13 62 1a 88 77 66 55 44 33 22 11 0f 00 00 00 05 00 80 00 00"
    # TLV 0x03 NWK_KEY (34 B): seq=0, key=0x44*16, alt_seq=1, alt_key=0xa5*16
    "03 22 00 44 44 44 44 44 44 44 44 44 44 44 44 44 44 44 44"
    "01 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5 a5"
    # TLV 0x04 COUNTERS (8 B): nwk_fc=8692 (0x000021f4), aps_tx=8792 (0x00002258)
    "04 08 f4 21 00 00 58 22 00 00"
    # TLV 0x05 TCLK_SEED (16 B): 0x5a*16
    "05 10 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a 5a"
    # TLV 0x10 NODE #1 (36 B, explicit): ieee=0x00158d00dead0003, nwk=0x3333,
    #   flags=0x59 (KEY=0x40 | key_state=3<<3 | rel=1), caps=0x08, aps_rx=0, nwk_rx=0, key=0x77*16
    "10 24 03 00 ad de 00 8d 15 00 33 33 59 08 00 00 00 00 00 00 00 00"
    "77 77 77 77 77 77 77 77 77 77 77 77 77 77 77 77"
)

# Source: zerostack/crates/zerostack-nwk-aps/tests/virtual_mesh.rs:5552, :11471
# and zerostack/crates/zerostack-nwk-aps/src/znp/backup.rs:18758 (`export_err`)
_FW_ERR_INVALID_PARAM = bytes.fromhex("02 00 00 ff ff")
_FW_ERR_UNINIT = bytes.fromhex("09 00 00 ff ff")
_FW_ERR_OPER_FAILED = bytes.fromhex("0a 00 00 ff ff")
_FW_ERR_STALE = bytes.fromhex("b0 04 00 ff ff")


def _srsp_frame(payload: bytes) -> mt.MtFrame:
    return mt.MtFrame(cmd0=0x61, cmd1=mt.MtSysCommand.ZS_BACKUP_EXPORT, payload=payload)


def _minimal_valid_records(
    *,
    count: int = 0,
    nwk_addr: int = 0,
    channel: int = 11,
    channel_mask: int = 1 << 11,
    tclk_seed: bytes | None = bytes(range(0x10, 0x20)),
) -> list[backup.BackupRecord]:
    recs: list[backup.BackupRecord] = [
        backup.BackupHeaderRecord(capacity=16, count=count, ieee=0x00124B0000000001, revision=20261217),
        backup.BackupNibRecord(
            pan_id=0x1A62,
            extended_pan_id=0x1122334455667788,
            channel=channel,
            nwk_update_id=0,
            nwk_addr=nwk_addr,
            security_level=5,
            channel_mask=channel_mask,
        ),
        backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x11" * 16),
        backup.BackupCountersRecord(nwk_frame_counter=100, aps_tx_counter=50),
    ]
    if tclk_seed is not None:
        recs.append(backup.BackupTclkSeedRecord(seed=tclk_seed))
    return recs


# ---------------------------------------------------------------------------
# Framing & Firmware Golden Vector Tests
# ---------------------------------------------------------------------------


def test_backup_constants_and_export_sreq_framing() -> None:
    assert wirespec.backup is backup
    assert int(mt.MtSysCommand.ZS_BACKUP_EXPORT) == 0x70
    assert int(mt.MtSysCommand.ZS_BACKUP_IMPORT) == 0x71
    assert backup.BACKUP_STATUS_UNINIT == 0x09
    assert backup.BACKUP_STATUS_STALE == 0xB0

    req = backup.encode_backup_export_req(cursor=0, generation=0)
    assert req == bytes.fromhex("fe0421700000000055")

    req2 = backup.encode_backup_export_req(cursor=3, generation=0x0102)
    decoded_req, next_off = mt.decode_mt_frame(req2)
    assert next_off == len(req2)
    assert decoded_req == mt.MtFrame(cmd0=0x21, cmd1=0x70, payload=bytes.fromhex("03000201"))

    caps = runtime.ZsCapsInfo(
        status=0,
        version=1,
        granted=runtime.MT_ZS_CAPS_FAST_BACKUP,
        rx_budget=24,
        nodes=250,
        features=0x0700,
        compiled_runtimes=runtime.RuntimeCap.ALL,
    )
    assert runtime.supports_fast_backup(caps)
    assert not runtime.supports_fast_backup(
        runtime.ZsCapsInfo(
            status=0,
            version=1,
            granted=0,
            rx_budget=24,
            nodes=250,
            features=0x0400,
            compiled_runtimes=runtime.RuntimeCap.ZR,
        )
    )


def test_decode_firmware_archetype_multi_chunk_vector() -> None:
    chunk0 = backup.decode_backup_export_srsp(_srsp_frame(_FW_ARCHETYPE_CHUNK0_PAYLOAD), cursor=0)
    assert chunk0.status == 0
    assert chunk0.generation == 7
    assert chunk0.next_cursor == 6
    assert chunk0.is_done is False

    chunk1 = backup.decode_backup_export_srsp(_srsp_frame(_FW_ARCHETYPE_CHUNK1_PAYLOAD), cursor=6)
    assert chunk1.status == 0
    assert chunk1.generation == 7
    assert chunk1.next_cursor == 0xFFFF
    assert chunk1.is_done is True

    records = backup.decode_backup_records(chunk0.payload + chunk1.payload)
    expected_seed = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
    assert records == [
        backup.BackupHeaderRecord(capacity=8, count=6, ieee=0x00124B0000C0FFEE, revision=20261116),
        backup.BackupNibRecord(
            pan_id=0x1A62,
            extended_pan_id=0xDDCCBBAA88776655,
            channel=20,
            nwk_update_id=2,
            nwk_addr=0x0000,
            security_level=5,
            channel_mask=1 << 20,
        ),
        backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x5a" * 16),
        backup.BackupCountersRecord(nwk_frame_counter=271336, aps_tx_counter=24626),
        backup.BackupTclkSeedRecord(seed=expected_seed),
        backup.BackupNodeRecord(
            ieee=0x00124B0000000101,
            nwk_addr=0x1A01,
            relationship=1,
            key_state=3,
            capabilities=0x00,
            aps_rx_counter=11,
            nwk_rx_counter=0,
            derived_key_shift=3,
        ),
        backup.BackupNodeRecord(
            ieee=0x00124B0000000102,
            nwk_addr=0x1A02,
            relationship=1,
            key_state=0,
            capabilities=0x00,
            aps_rx_counter=0,
            nwk_rx_counter=0,
        ),
        backup.BackupNodeRecord(
            ieee=0x54EF441001305D89,
            nwk_addr=0x76FF,
            relationship=3,
            key_state=0,
            capabilities=0x00,
            aps_rx_counter=0,
            nwk_rx_counter=0,
        ),
        backup.BackupNodeRecord(
            ieee=0x00124B0000000103,
            nwk_addr=0x3344,
            relationship=3,
            key_state=3,
            capabilities=0x00,
            aps_rx_counter=22,
            nwk_rx_counter=0,
            explicit_key=b"\xa3" * 16,
        ),
        backup.BackupNodeRecord(
            ieee=0x00124B0000000105,
            nwk_addr=0xFFFE,
            relationship=3,
            key_state=3,
            capabilities=0x00,
            aps_rx_counter=33,
            nwk_rx_counter=0,
            explicit_key=b"\xe5" * 16,
        ),
        backup.BackupNodeRecord(
            ieee=0x00124B0000000106,
            nwk_addr=0xFFFE,
            relationship=4,
            key_state=3,
            capabilities=0x00,
            aps_rx_counter=44,
            nwk_rx_counter=0,
            derived_key_shift=7,
        ),
    ]

    # Re-encoding every decoded record reproduces the exact firmware bytes.
    assert b"".join(backup.encode_backup_record(r) for r in records) == chunk0.payload + chunk1.payload

    cb = backup.records_to_backup(records)
    assert cb.coordinator_ieee == 0x00124B0000C0FFEE
    assert cb.pan_id == 0x1A62
    assert cb.extended_pan_id == 0xDDCCBBAA88776655
    assert cb.channel == 20
    assert cb.channel_mask == (20,)
    assert cb.nwk_update_id == 2
    assert cb.security_level == 5
    assert cb.network_key == b"\x5a" * 16
    assert cb.key_sequence_number == 0
    assert cb.frame_counter == 271336
    assert cb.tclk_seed == expected_seed
    assert cb.devices == (
        backup.BackupDevice(
            ieee=0x00124B0000000101,
            nwk_addr=0x1A01,
            is_child=True,
            link_key=backup.BackupLinkKey(
                key=bytes.fromhex("4255657687d3bbbacaddedfe0f5b3332"),
                rx_counter=11,
                tx_counter=24626,
            ),
        ),
        backup.BackupDevice(ieee=0x00124B0000000102, nwk_addr=0x1A02, is_child=True, link_key=None),
        backup.BackupDevice(ieee=0x54EF441001305D89, nwk_addr=0x76FF, is_child=False, link_key=None),
        backup.BackupDevice(
            ieee=0x00124B0000000103,
            nwk_addr=0x3344,
            is_child=False,
            link_key=backup.BackupLinkKey(key=b"\xa3" * 16, rx_counter=22, tx_counter=24626),
        ),
        backup.BackupDevice(
            ieee=0x00124B0000000105,
            nwk_addr=None,
            is_child=False,
            link_key=backup.BackupLinkKey(key=b"\xe5" * 16, rx_counter=33, tx_counter=24626),
        ),
        backup.BackupDevice(
            ieee=0x00124B0000000106,
            nwk_addr=None,
            is_child=True,
            link_key=backup.BackupLinkKey(
                key=bytes.fromhex("8199a9bacb97fffe09112132431f7776"),
                rx_counter=44,
                tx_counter=24626,
            ),
        ),
    )


def test_decode_firmware_alt_nwk_key_vector() -> None:
    chunk = backup.decode_backup_export_srsp(_srsp_frame(_FW_ALT_KEY_CHUNK0_PAYLOAD), cursor=0)
    assert chunk.status == 0
    assert chunk.generation == 5
    assert chunk.next_cursor == 0xFFFF
    assert chunk.is_done is True

    records = backup.decode_backup_records(chunk.payload)
    assert records == [
        backup.BackupHeaderRecord(capacity=16, count=1, ieee=0x00124B0000F80003, revision=20261215),
        backup.BackupNibRecord(
            pan_id=0x1A62,
            extended_pan_id=0x1122334455667788,
            channel=15,
            nwk_update_id=0,
            nwk_addr=0x0000,
            security_level=5,
            channel_mask=1 << 15,
        ),
        backup.BackupNwkKeyRecord(
            sequence_number=0,
            key=b"\x44" * 16,
            alt_sequence_number=1,
            alt_key=b"\xa5" * 16,
        ),
        backup.BackupCountersRecord(nwk_frame_counter=8692, aps_tx_counter=8792),
        backup.BackupTclkSeedRecord(seed=b"\x5a" * 16),
        backup.BackupNodeRecord(
            ieee=0x00158D00DEAD0003,
            nwk_addr=0x3333,
            relationship=1,
            key_state=3,
            capabilities=0x08,
            aps_rx_counter=0,
            nwk_rx_counter=0,
            explicit_key=b"\x77" * 16,
        ),
    ]

    assert b"".join(backup.encode_backup_record(r) for r in records) == chunk.payload

    cb = backup.records_to_backup(records)
    assert cb.coordinator_ieee == 0x00124B0000F80003
    assert cb.channel == 15
    assert cb.channel_mask == (15,)
    assert cb.network_key == b"\x44" * 16
    assert cb.frame_counter == 8692
    assert cb.devices == (
        backup.BackupDevice(
            ieee=0x00158D00DEAD0003,
            nwk_addr=0x3333,
            is_child=True,
            link_key=backup.BackupLinkKey(key=b"\x77" * 16, rx_counter=0, tx_counter=8792),
        ),
    )


def test_open_coordinator_json_serialization_and_coordinator_self_filter() -> None:
    recs = _minimal_valid_records(count=1, channel=20, channel_mask=1 << 15, tclk_seed=b"\x00" * 16)
    recs.extend(
        [
            # Coordinator self entry must be skipped and not counted against HEADER.count.
            backup.BackupNodeRecord(
                ieee=0x00124B0000000001,
                nwk_addr=0x0000,
                relationship=0,
                key_state=0,
                capabilities=0x8E,
                aps_rx_counter=0,
                nwk_rx_counter=0,
            ),
            backup.BackupNodeRecord(
                ieee=0xA4C13800AABBCCDD,
                nwk_addr=0x5678,
                relationship=2,
                key_state=2,
                capabilities=0x8E,
                aps_rx_counter=12,
                nwk_rx_counter=34,
                explicit_key=bytes(range(0x30, 0x40)),
            ),
        ]
    )
    cb = backup.records_to_backup(recs)
    assert cb.tclk_seed is None
    assert cb.channel_mask == (15, 20)

    fixed_date = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
    doc = backup.backup_to_open_coordinator_json(cb, source="flashio", date=fixed_date, counter_margin=2500)
    serialized = json.loads(json.dumps(doc))
    assert serialized == {
        "metadata": {
            "format": "zigpy/open-coordinator-backup",
            "version": 1,
            "source": "flashio",
            "internal": {"date": "2026-12-17T12:00:00.000Z"},
        },
        "stack_specific": {},
        "coordinator_ieee": "00124b0000000001",
        "pan_id": "1a62",
        "extended_pan_id": "1122334455667788",
        "nwk_update_id": 0,
        "security_level": 5,
        "channel": 20,
        "channel_mask": [15, 20],
        "network_key": {
            "key": ("11" * 16),
            "sequence_number": 0,
            "frame_counter": 2600,
        },
        "devices": [
            {
                "nwk_address": "5678",
                "ieee_address": "a4c13800aabbccdd",
                "is_child": False,
                "link_key": {
                    "key": bytes(range(0x30, 0x40)).hex(),
                    "rx_counter": 12,
                    "tx_counter": 50,
                },
            }
        ],
    }

    # Default date (None), non-empty tclk_seed, and keyless device (no link_key key in JSON).
    cb_with_seed = backup.records_to_backup(
        [
            *_minimal_valid_records(count=1, channel=0, channel_mask=1 << 11),
            backup.BackupNodeRecord(
                ieee=0x00158D0000000002,
                nwk_addr=0xFFFE,
                relationship=1,
                key_state=0,
                capabilities=0x80,
                aps_rx_counter=0,
                nwk_rx_counter=0,
            ),
        ]
    )
    assert cb_with_seed.channel_mask == (11,)
    doc2 = backup.backup_to_open_coordinator_json(cb_with_seed)
    assert doc2["stack_specific"] == {"zstack": {"tclk_seed": bytes(range(0x10, 0x20)).hex()}}
    assert doc2["devices"] == [
        {"nwk_address": None, "ieee_address": "00158d0000000002", "is_child": True},
    ]


# ---------------------------------------------------------------------------
# Finding 1: SRSP status errors, cursor 0 empty payload, and NODE count mismatch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "expected_status", "expected_gen"),
    [
        (_FW_ERR_INVALID_PARAM, 0x02, 0),
        (_FW_ERR_UNINIT, 0x09, 0),
        (_FW_ERR_OPER_FAILED, 0x0A, 0),
        (_FW_ERR_STALE, 0xB0, 4),
        (bytes.fromhex("b0 08 00 ff ff"), 0xB0, 8),
    ],
)
def test_decode_backup_export_srsp_raises_on_nonzero_status(
    payload: bytes,
    expected_status: int,
    expected_gen: int,
) -> None:
    with pytest.raises(backup.BackupExportStatusError, match=f"0x{expected_status:02X}") as exc_info:
        backup.decode_backup_export_srsp(_srsp_frame(payload))
    assert isinstance(exc_info.value, backup.BackupWireError)
    assert exc_info.value.status == expected_status
    assert exc_info.value.generation == expected_gen


def test_decode_backup_export_srsp_cursor_zero_requires_nonempty_payload() -> None:
    empty_done = _srsp_frame(bytes.fromhex("00 01 00 ff ff"))
    with pytest.raises(backup.BackupWireError, match="empty record payload"):
        backup.decode_backup_export_srsp(empty_done, cursor=0)

    # A continuation chunk (cursor > 0) MAY legitimately have an empty payload when done.
    chunk = backup.decode_backup_export_srsp(empty_done, cursor=6)
    assert chunk == backup.BackupExportChunk(status=0, generation=1, next_cursor=0xFFFF, payload=b"")
    assert chunk.is_done is True


@pytest.mark.parametrize(
    ("frame", "cursor", "exc_type", "pattern"),
    [
        (
            mt.MtFrame(cmd0=0x21, cmd1=0x70, payload=b"\x00\x00\x00\xff\xff"),
            0,
            mt.MtFrameError,
            "expected SYS_ZS_BACKUP_EXPORT SRSP",
        ),
        (
            mt.MtFrame(cmd0=0x61, cmd1=0x71, payload=b"\x00\x00\x00\xff\xff"),
            0,
            mt.MtFrameError,
            "expected SYS_ZS_BACKUP_EXPORT SRSP",
        ),
        (_srsp_frame(b"\x00\x00\x00\xff"), 0, mt.MtFrameError, "at least 5 bytes"),
        (_srsp_frame(bytes.fromhex("00 01 00 ff ff 01")), True, backup.BackupWireError, "cursor"),
        (_srsp_frame(bytes.fromhex("00 01 00 ff ff 01")), -1, backup.BackupWireError, "cursor"),
        (_srsp_frame(bytes.fromhex("00 01 00 ff ff 01")), 0x10000, backup.BackupWireError, "cursor"),
    ],
)
def test_decode_backup_export_srsp_frame_and_cursor_validation(
    frame: mt.MtFrame,
    cursor: int,
    exc_type: type[Exception],
    pattern: str,
) -> None:
    with pytest.raises(exc_type, match=pattern):
        backup.decode_backup_export_srsp(frame, cursor=cursor)


@pytest.mark.parametrize(
    ("cursor", "generation", "pattern"),
    [
        (True, 0, "not bool"),
        (0, False, "not bool"),
        (-1, 0, "u16 range"),
        (0x10000, 0, "u16 range"),
        (0, -1, "u16 range"),
        (0, 0x10000, "u16 range"),
    ],
)
def test_encode_backup_export_req_rejects_invalid_args(cursor: int, generation: int, pattern: str) -> None:
    with pytest.raises(mt.MtFrameError, match=pattern):
        backup.encode_backup_export_req(cursor=cursor, generation=generation)


@pytest.mark.parametrize(
    ("header_count", "node_count"),
    [
        (2, 0),
        (2, 1),
        (0, 1),
    ],
)
def test_records_to_backup_rejects_node_count_mismatch(header_count: int, node_count: int) -> None:
    recs = _minimal_valid_records(count=header_count)
    # Coordinator self entry must not mask a mismatch.
    recs.append(
        backup.BackupNodeRecord(
            ieee=0x00124B0000000001,
            nwk_addr=0x0000,
            relationship=0,
            key_state=0,
            capabilities=0x8E,
            aps_rx_counter=0,
            nwk_rx_counter=0,
        )
    )
    for i in range(node_count):
        recs.append(
            backup.BackupNodeRecord(
                ieee=0x00158D0000000100 + i,
                nwk_addr=0x1000 + i,
                relationship=1,
                key_state=0,
                capabilities=0x80,
                aps_rx_counter=0,
                nwk_rx_counter=0,
            )
        )
    with pytest.raises(backup.BackupWireError, match="NODE count mismatch"):
        backup.records_to_backup(recs)


# ---------------------------------------------------------------------------
# Finding 2: Strict encoder range / enum / bool validation (no masking)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("record", "pattern"),
    [
        # HEADER range & bool
        (backup.BackupHeaderRecord(capacity=-1, count=0, ieee=1, revision=1), "header.capacity"),
        (backup.BackupHeaderRecord(capacity=70000, count=0, ieee=1, revision=1), "header.capacity"),
        (backup.BackupHeaderRecord(capacity=True, count=0, ieee=1, revision=1), "header.capacity"),
        (backup.BackupHeaderRecord(capacity=16, count=0x10000, ieee=1, revision=1), "header.count"),
        (backup.BackupHeaderRecord(capacity=16, count=0, ieee=-1, revision=1), "header.ieee"),
        (backup.BackupHeaderRecord(capacity=16, count=0, ieee=1 << 64, revision=1), "header.ieee"),
        (backup.BackupHeaderRecord(capacity=16, count=0, ieee=1, revision=1 << 32), "header.revision"),
        # NIB range & bool
        (
            backup.BackupNibRecord(
                pan_id=0x10000,
                extended_pan_id=1,
                channel=11,
                nwk_update_id=0,
                nwk_addr=0,
                security_level=5,
                channel_mask=0,
            ),
            "nib.pan_id",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1, extended_pan_id=-1, channel=11, nwk_update_id=0, nwk_addr=0, security_level=5, channel_mask=0
            ),
            "nib.extended_pan_id",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1, extended_pan_id=1, channel=256, nwk_update_id=0, nwk_addr=0, security_level=5, channel_mask=0
            ),
            "nib.channel",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1, extended_pan_id=1, channel=11, nwk_update_id=-1, nwk_addr=0, security_level=5, channel_mask=0
            ),
            "nib.nwk_update_id",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1,
                extended_pan_id=1,
                channel=11,
                nwk_update_id=0,
                nwk_addr=0x10000,
                security_level=5,
                channel_mask=0,
            ),
            "nib.nwk_addr",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1, extended_pan_id=1, channel=11, nwk_update_id=0, nwk_addr=0, security_level=256, channel_mask=0
            ),
            "nib.security_level",
        ),
        (
            backup.BackupNibRecord(
                pan_id=1,
                extended_pan_id=1,
                channel=11,
                nwk_update_id=0,
                nwk_addr=0,
                security_level=5,
                channel_mask=1 << 32,
            ),
            "nib.channel_mask",
        ),
        (
            backup.BackupNibRecord(
                pan_id=True,
                extended_pan_id=1,
                channel=11,
                nwk_update_id=0,
                nwk_addr=0,
                security_level=5,
                channel_mask=0,
            ),
            "nib.pan_id",
        ),
        # NWK_KEY range, length, half-specified alt, and alt_seq == 0xFF
        (backup.BackupNwkKeyRecord(sequence_number=256, key=b"\x11" * 16), "nwk_key.sequence_number"),
        (backup.BackupNwkKeyRecord(sequence_number=True, key=b"\x11" * 16), "nwk_key.sequence_number"),
        (backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x11" * 15), "NWK key must be 16 bytes"),
        (
            backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x11" * 16, alt_key=b"\x22" * 16),
            "both be set or both None",
        ),
        (
            backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x11" * 16, alt_sequence_number=1),
            "both be set or both None",
        ),
        (
            backup.BackupNwkKeyRecord(
                sequence_number=0, key=b"\x11" * 16, alt_sequence_number=0xFF, alt_key=b"\x22" * 16
            ),
            "nwk_key.alt_sequence_number",
        ),
        (
            backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x11" * 16, alt_sequence_number=1, alt_key=b"\x22" * 15),
            "alternate NWK key must be 16 bytes",
        ),
        # COUNTERS range
        (backup.BackupCountersRecord(nwk_frame_counter=-1, aps_tx_counter=0), "counters.nwk_frame_counter"),
        (backup.BackupCountersRecord(nwk_frame_counter=0, aps_tx_counter=1 << 32), "counters.aps_tx_counter"),
        # TCLK_SEED length
        (backup.BackupTclkSeedRecord(seed=b"\x10" * 15), "TCLK seed must be 16 bytes"),
        # NODE range, enum bounds, bool, and key conflicts
        (
            backup.BackupNodeRecord(
                ieee=-1, nwk_addr=1, relationship=1, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.ieee",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=0x10000,
                relationship=1,
                key_state=0,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=0,
            ),
            "node.nwk_addr",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=6, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.relationship",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=7, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.relationship",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=9, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.relationship",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=-1, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.relationship",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=True, key_state=0, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.relationship",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=1, key_state=5, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.key_state",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=1, key_state=9, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.key_state",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=1, key_state=False, capabilities=0, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.key_state",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=1, key_state=0, capabilities=256, aps_rx_counter=0, nwk_rx_counter=0
            ),
            "node.capabilities",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1, nwk_addr=1, relationship=1, key_state=0, capabilities=0, aps_rx_counter=-1, nwk_rx_counter=0
            ),
            "node.aps_rx_counter",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=1,
                relationship=1,
                key_state=0,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=1 << 32,
            ),
            "node.nwk_rx_counter",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=1,
                relationship=1,
                key_state=2,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=0,
                derived_key_shift=0,
                explicit_key=b"\xaa" * 16,
            ),
            "both explicit_key and derived_key_shift",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=1,
                relationship=1,
                key_state=2,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=0,
                explicit_key=b"\xaa" * 15,
            ),
            "explicit node key must be 16 bytes",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=1,
                relationship=1,
                key_state=2,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=0,
                derived_key_shift=16,
            ),
            "node.derived_key_shift",
        ),
        (
            backup.BackupNodeRecord(
                ieee=1,
                nwk_addr=1,
                relationship=1,
                key_state=2,
                capabilities=0,
                aps_rx_counter=0,
                nwk_rx_counter=0,
                derived_key_shift=True,
            ),
            "node.derived_key_shift",
        ),
    ],
)
def test_encode_backup_record_rejects_out_of_range_and_bool(record: backup.BackupRecord, pattern: str) -> None:
    with pytest.raises(backup.BackupWireError, match=pattern):
        backup.encode_backup_record(record)


# ---------------------------------------------------------------------------
# Finding 3: Duplicate singleton records rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("duplicate", "pattern"),
    [
        (backup.BackupHeaderRecord(capacity=16, count=0, ieee=0x00124B0000000001, revision=1), "duplicate HEADER"),
        (
            backup.BackupNibRecord(
                pan_id=0x1A62,
                extended_pan_id=0x1122334455667788,
                channel=11,
                nwk_update_id=0,
                nwk_addr=0,
                security_level=5,
                channel_mask=1 << 11,
            ),
            "duplicate NIB",
        ),
        (backup.BackupNwkKeyRecord(sequence_number=0, key=b"\x22" * 16), "duplicate NWK_KEY"),
        (backup.BackupCountersRecord(nwk_frame_counter=200, aps_tx_counter=60), "duplicate COUNTERS"),
        (backup.BackupTclkSeedRecord(seed=b"\x00" * 16), "duplicate TCLK_SEED"),
    ],
)
def test_records_to_backup_rejects_duplicate_singletons(duplicate: backup.BackupRecord, pattern: str) -> None:
    recs = _minimal_valid_records(tclk_seed=b"\x00" * 16)
    recs.append(duplicate)
    with pytest.raises(backup.BackupWireError, match=pattern):
        backup.records_to_backup(recs)


# ---------------------------------------------------------------------------
# Decoder negative tests: truncated TLVs, wrong lengths, bad NODE key modes,
# 34-byte NWK_KEY with alt_seq == 0xFF, missing mandatory records, derived key
# without TCLK seed, derive_tclk_key & JSON validation.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wire", "pattern"),
    [
        # Truncated TLVs
        (b"\x01", "trailing byte"),
        (b"\x04\x08\x00\x01", "truncated"),
        # Unknown tag
        (b"\x99\x01\x00", "malformed backup record 0x99"),
        # Wrong length / version per record type
        (b"\x01\x10" + b"\x01" + b"\x00" * 15, "malformed backup record 0x01"),  # HEADER len 16 != 17
        (b"\x01\x11" + b"\x02" + b"\x00" * 16, "malformed backup record 0x01"),  # HEADER version 2 != 1
        (b"\x02\x12" + b"\x00" * 18, "malformed backup record 0x02"),  # NIB len 18 != 19
        (b"\x03\x11" + b"\x00" * 17, "malformed backup record 0x03"),  # NWK_KEY len 17
        (
            b"\x03\x12" + b"\x00" + b"\x11" * 16 + b"\x01",
            "malformed backup record 0x03",
        ),  # 18B NWK_KEY with alt != 0xFF
        # Documented firmware behavior: 34-byte NWK_KEY whose alternate sequence is 0xFF is rejected
        # (firmware backup.rs decoder rejects 34B NWK_KEY with value[17] == 0xFF as InvalidNetworkKey).
        (b"\x03\x22" + b"\x00" + b"\x11" * 16 + b"\xff" + b"\x22" * 16, "malformed backup record 0x03"),
        (b"\x04\x07" + b"\x00" * 7, "malformed backup record 0x04"),  # COUNTERS len 7 != 8
        (b"\x05\x0f" + b"\x00" * 15, "malformed backup record 0x05"),  # TCLK_SEED len 15 != 16
        (b"\x10\x13" + b"\x00" * 19, "malformed backup record 0x10"),  # NODE len 19 < 20
        # Bad NODE flags (relationship > 5 or key_state > 4)
        (b"\x10\x14" + b"\x01" * 8 + b"\x34\x12" + bytes((0x06,)) + b"\x00" * 9, "malformed backup node flags"),
        (b"\x10\x14" + b"\x01" * 8 + b"\x34\x12" + bytes((5 << 3,)) + b"\x00" * 9, "malformed backup node flags"),
        # Bad NODE key modes and mismatched lengths
        (b"\x10\x15" + b"\x01" * 8 + b"\x34\x12" + bytes((0x00,)) + b"\x00" * 10, "key_mode=0x00"),  # None but 21B
        (b"\x10\x14" + b"\x01" * 8 + b"\x34\x12" + bytes((0x80,)) + b"\x00" * 9, "key_mode=0x80"),  # Derived but 20B
        (
            b"\x10\x15" + b"\x01" * 8 + b"\x34\x12" + bytes((0x80,)) + b"\x00" * 9 + b"\x10",
            "key_mode=0x80",
        ),  # Derived shift=16
        (b"\x10\x14" + b"\x01" * 8 + b"\x34\x12" + bytes((0x40,)) + b"\x00" * 9, "key_mode=0x40"),  # Explicit but 20B
        (
            b"\x10\x24" + b"\x01" * 8 + b"\x34\x12" + bytes((0xC0,)) + b"\x00" * 25,
            "key_mode=0xC0",
        ),  # Both KEY | DERIVED
    ],
)
def test_decode_backup_records_rejects_malformed_tlvs(wire: bytes, pattern: str) -> None:
    with pytest.raises(backup.BackupWireError, match=pattern):
        backup.decode_backup_records(wire)


@pytest.mark.parametrize(
    ("omit_index", "pattern"),
    [
        (0, "lacks HEADER"),
        (1, "lacks NIB"),
        (2, "lacks NWK_KEY"),
        (3, "lacks COUNTERS"),
    ],
)
def test_records_to_backup_rejects_missing_mandatory_records(omit_index: int, pattern: str) -> None:
    recs = _minimal_valid_records()
    del recs[omit_index]
    with pytest.raises(backup.BackupWireError, match=pattern):
        backup.records_to_backup(recs)


def test_records_to_backup_rejects_non_coordinator_and_invalid_derived_key() -> None:
    with pytest.raises(backup.BackupWireError, match="not coordinator"):
        backup.records_to_backup(_minimal_valid_records(nwk_addr=0x1234))

    # Derived key without TCLK seed
    recs_no_seed = _minimal_valid_records(count=1, tclk_seed=None)
    recs_no_seed.append(
        backup.BackupNodeRecord(
            ieee=0x00158D0000000001,
            nwk_addr=0x1234,
            relationship=1,
            key_state=2,
            capabilities=0x80,
            aps_rx_counter=0,
            nwk_rx_counter=0,
            derived_key_shift=3,
        )
    )
    with pytest.raises(backup.BackupWireError, match="without TCLK seed"):
        backup.records_to_backup(recs_no_seed)

    # Derived key with key_state == 0
    recs_bad_state = _minimal_valid_records(count=1)
    recs_bad_state.append(
        backup.BackupNodeRecord(
            ieee=0x00158D0000000001,
            nwk_addr=0x1234,
            relationship=1,
            key_state=0,
            capabilities=0x80,
            aps_rx_counter=0,
            nwk_rx_counter=0,
            derived_key_shift=3,
        )
    )
    with pytest.raises(backup.BackupWireError, match="without TCLK seed or valid key_state"):
        backup.records_to_backup(recs_bad_state)


@pytest.mark.parametrize(
    ("seed", "ieee", "shift", "pattern"),
    [
        (b"\x00" * 15, 1, 0, "TCLK seed must be 16 bytes"),
        (b"\x00" * 16, -1, 0, "ieee"),
        (b"\x00" * 16, True, 0, "ieee"),
        (b"\x00" * 16, 1, -1, "shift"),
        (b"\x00" * 16, 1, 16, "shift"),
        (b"\x00" * 16, 1, True, "shift"),
    ],
)
def test_derive_tclk_key_validation(seed: bytes, ieee: int, shift: int, pattern: str) -> None:
    with pytest.raises(backup.BackupWireError, match=pattern):
        backup.derive_tclk_key(seed, ieee, shift)


@pytest.mark.parametrize("margin", [-1, True])
def test_backup_to_open_coordinator_json_rejects_bad_counter_margin(margin: int) -> None:
    cb = backup.records_to_backup(_minimal_valid_records())
    with pytest.raises(backup.BackupWireError, match="counter_margin"):
        backup.backup_to_open_coordinator_json(cb, counter_margin=margin)
