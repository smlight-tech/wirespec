# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.esp (partition tables, otadata rollback state machine, app headers)."""

from __future__ import annotations

import hashlib
import struct

import pytest

from wirespec import esp


def _build_partition_table(
    entries: list[tuple[str, int, int, int, int, int]],
    *,
    with_md5: bool = True,
    pad_to_table: bool = True,
) -> bytes:
    buf = bytearray()
    for label, ptype, subtype, offset, size, flags in entries:
        buf.extend(
            struct.pack(
                "<HBBII16sI",
                esp.ENTRY_MAGIC,
                ptype,
                subtype,
                offset,
                size,
                label.encode("ascii"),
                flags,
            )
        )
    if with_md5:
        digest = hashlib.md5(buf).digest()
        buf.extend(struct.pack("<H14s16s", esp.MD5_MAGIC, b"\xff" * 14, digest))
    if pad_to_table:
        buf.extend(b"\xff" * (esp.PARTITION_TABLE_SIZE - len(buf)))
    return bytes(buf)


def _standard_table_bytes() -> bytes:
    return _build_partition_table(
        [
            ("nvs", esp.PartitionType.DATA, esp.DataSubtype.NVS, 0x9000, 0x5000, 0),
            ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
            ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x640000, 0),
            ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_0 + 1, 0x650000, 0x640000, 0),
            ("spiffs", esp.PartitionType.DATA, esp.DataSubtype.SPIFFS, 0xC90000, 0x360000, 0),
            ("coredump", esp.PartitionType.DATA, esp.DataSubtype.COREDUMP, 0xFF0000, 0x10000, 0),
        ]
    )


def _sector_entry(seq: int, state: int, crc: int | None = None) -> bytes:
    actual_crc = esp.otadata_crc(seq) if crc is None else crc
    raw = struct.pack("<I20sII", seq, b"\xff" * 20, state, actual_crc)
    return raw + b"\xff" * (esp.SECTOR_SIZE - len(raw))


def _apply_sector(otadata: bytes, offset: int, sector: bytes) -> bytes:
    out = bytearray(otadata)
    out[offset : offset + esp.SECTOR_SIZE] = sector
    return bytes(out)


def test_parse_partition_table_valid_and_helpers() -> None:
    table = esp.parse_partition_table(_standard_table_bytes())
    assert [p.label for p in table.ota_slots] == ["app0", "app1"]
    assert table.otadata == table.by_label("otadata")
    assert table.nvs == table.by_label("nvs")
    assert table.filesystem == table.by_label("spiffs")
    assert table.end == 0x1000000
    assert table.ota_slots[0].ota_index == 0
    assert table.ota_slots[1].ota_index == 1
    assert table.ota_slots[0].describe()["label"] == "app0"
    assert table.same_layout(esp.parse_partition_table(_standard_table_bytes()))
    assert table.md5_verified is True

    no_md5_raw = _build_partition_table(
        [
            ("nvs", esp.PartitionType.DATA, esp.DataSubtype.NVS, 0x9000, 0x5000, 0),
            ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
            ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x640000, 0),
            ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_0 + 1, 0x650000, 0x640000, 0),
            ("spiffs", esp.PartitionType.DATA, esp.DataSubtype.SPIFFS, 0xC90000, 0x360000, 0),
            ("coredump", esp.PartitionType.DATA, esp.DataSubtype.COREDUMP, 0xFF0000, 0x10000, 0),
        ],
        with_md5=False,
    )
    table_no_md5 = esp.parse_partition_table(no_md5_raw)
    assert table_no_md5.md5_verified is False
    assert table == table_no_md5
    assert table == esp.PartitionTable(table.partitions)

    with pytest.raises(esp.PartitionTableSpecError):
        table.by_label("missing")
    with pytest.raises(esp.PartitionTableSpecError):
        _ = table.by_label("nvs").ota_index


def test_parse_partition_table_rejects_corruption() -> None:
    with pytest.raises(esp.PartitionTableSpecError):
        esp.parse_partition_table(b"\xff" * esp.ENTRY_SIZE)
    with pytest.raises(esp.PartitionTableSpecError):
        esp.parse_partition_table(b"\xff" * esp.PARTITION_TABLE_SIZE)

    # Corrupted MD5
    raw = bytearray(_standard_table_bytes())
    raw[0x20 * 6 + 20] ^= 0xFF
    with pytest.raises(esp.PartitionTableSpecError, match="MD5"):
        esp.parse_partition_table(bytes(raw))

    # Unknown magic
    bad_magic = b"\x12\x34" + b"\x00" * 30
    with pytest.raises(esp.PartitionTableSpecError, match="magic"):
        esp.parse_partition_table(bad_magic)

    # Duplicate label
    dup = _build_partition_table(
        [
            ("nvs", esp.PartitionType.DATA, esp.DataSubtype.NVS, 0x9000, 0x5000, 0),
            ("nvs", esp.PartitionType.DATA, esp.DataSubtype.PHY, 0xE000, 0x1000, 0),
        ]
    )
    with pytest.raises(esp.PartitionTableSpecError, match="duplicate"):
        esp.parse_partition_table(dup)

    # Overlap
    overlap = _build_partition_table(
        [
            ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x20000, 0),
            ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_1, 0x20000, 0x20000, 0),
        ]
    )
    with pytest.raises(esp.PartitionTableSpecError, match="overlap"):
        esp.parse_partition_table(overlap)

    # Below table end
    low = _build_partition_table([("nvs", esp.PartitionType.DATA, esp.DataSubtype.NVS, 0x8000, 0x1000, 0)])
    with pytest.raises(esp.PartitionTableSpecError, match="invalid range"):
        esp.parse_partition_table(low)


def test_otadata_crc_and_entry_filtering() -> None:
    assert esp.otadata_crc(1) == 0x4743989A
    assert esp.otadata_crc(2) == 0x55F63774

    erased = b"\xff" * (2 * esp.SECTOR_SIZE)
    assert esp.valid_ota_entries(erased) == []
    assert esp.confirmed_ota_entries(erased) == []

    # seq=0, INVALID, ABORTED, bad CRC all rejected
    assert esp.valid_ota_entries(_sector_entry(0, esp.OtaState.VALID) + _sector_entry(2, esp.OtaState.ABORTED)) == []
    assert (
        esp.valid_ota_entries(_sector_entry(1, esp.OtaState.INVALID) + _sector_entry(2, esp.OtaState.VALID, crc=1))
        == []
    )

    mixed = _sector_entry(1, esp.OtaState.VALID) + _sector_entry(2, esp.OtaState.PENDING_VERIFY)
    valid = esp.valid_ota_entries(mixed)
    assert [e.seq for e in valid] == [1, 2]
    confirmed = esp.confirmed_ota_entries(mixed)
    assert [e.seq for e in confirmed] == [1]


def test_otadata_running_target_and_select_rollback_safety() -> None:
    table = esp.parse_partition_table(_standard_table_bytes())
    app0, app1 = table.ota_slots
    erased = b"\xff" * (2 * esp.SECTOR_SIZE)

    # Erased otadata: running is implicit app0, target is app1
    assert esp.running_slot(table, erased) == app0
    assert esp.target_slot(table, erased) == app1

    # Confirmed app0 in sector 0, unconfirmed NEW app1 in sector 1:
    # running is app1, but target MUST protect confirmed app0 by targeting app1 again,
    # and select_slot MUST write sector 1 (never overwriting sector 0!).
    s0_valid_s1_new = _sector_entry(1, esp.OtaState.VALID) + _sector_entry(2, esp.OtaState.NEW)
    assert esp.running_slot(table, s0_valid_s1_new) == app1
    target = esp.target_slot(table, s0_valid_s1_new)
    assert target == app1
    offset, sector = esp.select_slot(table, s0_valid_s1_new, target, esp.OtaState.NEW)
    assert offset == esp.SECTOR_SIZE
    updated = _apply_sector(s0_valid_s1_new, offset, sector)
    assert updated[: esp.SECTOR_SIZE] == s0_valid_s1_new[: esp.SECTOR_SIZE]
    assert esp.running_slot(table, updated) == app1
    assert struct.unpack_from("<I", sector, 0)[0] == 4

    # Only unconfirmed PENDING_VERIFY entry in sector 0 (app1):
    # target_slot targets app1 to preserve implicit clean-install app0 fallback,
    # and select_slot overwrites sector 0 (newest.sector).
    only_unconfirmed = _sector_entry(2, esp.OtaState.PENDING_VERIFY) + b"\xff" * esp.SECTOR_SIZE
    assert esp.target_slot(table, only_unconfirmed) == app1
    offset2, sector2 = esp.select_slot(table, only_unconfirmed, app1, esp.OtaState.NEW)
    assert offset2 == 0
    assert struct.unpack_from("<I", sector2, 0)[0] == 4

    # Confirmed app1 in sector 1 -> targets app0 and writes sector 0
    app1_confirmed = _sector_entry(1, esp.OtaState.VALID) + _sector_entry(2, esp.OtaState.VALID)
    assert esp.target_slot(table, app1_confirmed) == app0
    offset3, sector3 = esp.select_slot(table, app1_confirmed, app0, esp.OtaState.NEW)
    assert offset3 == 0
    assert struct.unpack_from("<I", sector3, 0)[0] == 3

    # Confirmed UNDEFINED state (legacy ESP-IDF without rollback) protects slot
    legacy_confirmed = _sector_entry(1, esp.OtaState.UNDEFINED) + _sector_entry(2, esp.OtaState.NEW)
    assert [e.seq for e in esp.confirmed_ota_entries(legacy_confirmed)] == [1]
    assert esp.target_slot(table, legacy_confirmed) == app1
    offset4, _ = esp.select_slot(table, legacy_confirmed, app1, esp.OtaState.NEW)
    assert offset4 == esp.SECTOR_SIZE

    # Single slot table cannot do safe target selection
    single_slot_table = esp.parse_partition_table(
        _build_partition_table(
            [
                ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
                ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x100000, 0),
            ]
        )
    )
    with pytest.raises(esp.OtaDataSpecError, match=">= 2"):
        esp.target_slot(single_slot_table, erased)
    with pytest.raises(esp.OtaDataSpecError):
        esp.select_slot(table, erased, table.by_label("nvs"), esp.OtaState.NEW)


def test_select_slot_non_contiguous_offset_and_overflow() -> None:
    erased = b"\xff" * (2 * esp.SECTOR_SIZE)

    # Non-contiguous subtypes (OTA_0, OTA_2) violate ESP-IDF contiguous ota_0..ota_N indexing
    non_contig = esp.parse_partition_table(
        _build_partition_table(
            [
                ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
                ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x100000, 0),
                ("app2", esp.PartitionType.APP, esp.AppSubtype.OTA_2, 0x110000, 0x100000, 0),
            ]
        )
    )
    _, a2 = non_contig.ota_slots
    with pytest.raises(esp.OtaDataSpecError, match="contiguous"):
        esp.running_slot(non_contig, erased)
    with pytest.raises(esp.OtaDataSpecError, match="contiguous"):
        esp.target_slot(non_contig, erased)
    with pytest.raises(esp.OtaDataSpecError, match="contiguous"):
        esp.select_slot(non_contig, erased, a2, esp.OtaState.NEW)

    # Offset starting subtypes (OTA_1, OTA_2) must also be rejected
    offset_table = esp.parse_partition_table(
        _build_partition_table(
            [
                ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
                ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_1, 0x10000, 0x100000, 0),
                ("app2", esp.PartitionType.APP, esp.AppSubtype.OTA_2, 0x110000, 0x100000, 0),
            ]
        )
    )
    s1, _ = offset_table.ota_slots
    with pytest.raises(esp.OtaDataSpecError, match="contiguous"):
        esp.running_slot(offset_table, erased)
    with pytest.raises(esp.OtaDataSpecError, match="contiguous"):
        esp.select_slot(offset_table, erased, s1, esp.OtaState.VALID)

    # Contiguous 3-slot table (OTA_0, OTA_1, OTA_2) selects by subtype index
    three_slots = esp.parse_partition_table(
        _build_partition_table(
            [
                ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
                ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x10000, 0x80000, 0),
                ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_1, 0x90000, 0x80000, 0),
                ("app2", esp.PartitionType.APP, esp.AppSubtype.OTA_2, 0x110000, 0x80000, 0),
            ]
        )
    )
    t0, _, t2 = three_slots.ota_slots
    off3, sec3 = esp.select_slot(three_slots, erased, t2, esp.OtaState.NEW)
    ota3 = _apply_sector(erased, off3, sec3)
    assert esp.running_slot(three_slots, ota3) == t2
    off4, sec4 = esp.select_slot(three_slots, ota3, t0, esp.OtaState.VALID)
    ota4 = _apply_sector(ota3, off4, sec4)
    assert esp.running_slot(three_slots, ota4) == t0

    # Overflow near ERASED_SEQ - 1
    std_table = esp.parse_partition_table(_standard_table_bytes())
    std_app0, std_app1 = std_table.ota_slots
    at_limit = _sector_entry(esp.ERASED_SEQ - 1, esp.OtaState.VALID) + b"\xff" * esp.SECTOR_SIZE
    with pytest.raises(esp.OtaDataSpecError, match="overflow"):
        esp.select_slot(std_table, at_limit, std_app0, esp.OtaState.NEW)

    near_limit = _sector_entry(esp.ERASED_SEQ - 2, esp.OtaState.VALID) + b"\xff" * esp.SECTOR_SIZE
    off_ok, sec_ok = esp.select_slot(std_table, near_limit, std_app1, esp.OtaState.VALID)
    assert struct.unpack_from("<I", sec_ok, 0)[0] == esp.ERASED_SEQ - 1
    assert off_ok == esp.SECTOR_SIZE
    with pytest.raises(esp.OtaDataSpecError, match="overflow"):
        esp.select_slot(std_table, near_limit, std_app0, esp.OtaState.NEW)


def test_esp_idf_v55_reference_vectors_factory_and_rollback() -> None:
    # Independent ESP-IDF v5.5 bootloader_common_ota_select_crc() reference vectors
    assert esp.otadata_crc(1) == 0x4743989A
    assert esp.otadata_crc(2) == 0x55F63774
    assert esp.otadata_crc(3) == 0xED4A5011
    assert esp.otadata_crc(4) == 0x709D68A8
    assert esp.otadata_crc(5) == 0xC8210FCD
    assert esp.otadata_crc(6) == 0xDA94A023

    # Partition table with factory + ota_0 + ota_1 + otadata
    factory_table = esp.parse_partition_table(
        _build_partition_table(
            [
                ("otadata", esp.PartitionType.DATA, esp.DataSubtype.OTA, 0xE000, 0x2000, 0),
                ("factory", esp.PartitionType.APP, esp.AppSubtype.FACTORY, 0x10000, 0x100000, 0),
                ("app0", esp.PartitionType.APP, esp.AppSubtype.OTA_0, 0x110000, 0x100000, 0),
                ("app1", esp.PartitionType.APP, esp.AppSubtype.OTA_1, 0x210000, 0x100000, 0),
            ]
        )
    )
    assert factory_table.md5_verified is True
    factory = factory_table.factory
    assert factory is not None
    ota0, ota1 = factory_table.ota_slots

    erased = b"\xff" * (2 * esp.SECTOR_SIZE)
    assert esp.running_slot(factory_table, erased) == factory
    assert esp.target_slot(factory_table, erased) == ota0

    # Write seq=1 VALID to ota_0: bootloader switches from factory to ota_0, next target is ota_1
    off1, sec1 = esp.select_slot(factory_table, erased, ota0, esp.OtaState.VALID)
    assert struct.unpack_from("<III", sec1, 0)[0] == 1
    assert struct.unpack_from("<I", sec1, 28)[0] == 0x4743989A
    ota_s0 = _apply_sector(erased, off1, sec1)
    assert esp.running_slot(factory_table, ota_s0) == ota0
    assert esp.target_slot(factory_table, ota_s0) == ota1

    # Write seq=2 PENDING_VERIFY to ota_1 with CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE behavior
    off2, sec2 = esp.select_slot(factory_table, ota_s0, ota1, esp.OtaState.PENDING_VERIFY)
    ota_pending = _apply_sector(ota_s0, off2, sec2)
    assert esp.running_slot(factory_table, ota_pending, rollback_enabled=False) == ota1
    assert esp.running_slot(factory_table, ota_pending, rollback_enabled=True) == ota0
    assert esp.target_slot(factory_table, ota_pending, rollback_enabled=True) == ota1

    # If only PENDING_VERIFY exists alongside factory, rollback_enabled=True falls back to factory
    pending_only = _sector_entry(1, esp.OtaState.PENDING_VERIFY) + b"\xff" * esp.SECTOR_SIZE
    assert esp.running_slot(factory_table, pending_only, rollback_enabled=True) == factory
    assert esp.target_slot(factory_table, pending_only, rollback_enabled=True) == ota0


def test_app_description() -> None:
    app_header = bytearray(0x220)
    app_header[0] = esp.ESP_IMAGE_MAGIC
    struct.pack_into(
        "<II8x32s32s16s16s32s",
        app_header,
        esp.APP_DESC_OFFSET,
        esp.APP_DESC_MAGIC,
        0,
        b"v3.5.0",
        b"my-firmware",
        b"12:00:00",
        b"Dec  1 2026",
        b"v5.5.4",
    )

    desc = esp.parse_app_description(bytes(app_header))
    assert esp.parse_app_description(app_header) == desc
    assert esp.parse_app_description(memoryview(app_header)) == desc
    assert desc == esp.AppDescription(
        version="v3.5.0",
        project_name="my-firmware",
        compile_time="12:00:00",
        compile_date="Dec  1 2026",
        idf_version="v5.5.4",
    )

    # Bootloader image instead of app
    bootloader = bytearray(0x140)
    bootloader[0] = esp.ESP_IMAGE_MAGIC
    bootloader[esp.APP_DESC_OFFSET] = esp.BOOTLOADER_DESC_MAGIC
    with pytest.raises(esp.AppDescSpecError, match="bootloader"):
        esp.parse_app_description(bytes(bootloader))

    # Missing esp_app_desc_t magic
    bad_magic_app = bytearray(0x140)
    bad_magic_app[0] = esp.ESP_IMAGE_MAGIC
    struct.pack_into("<I", bad_magic_app, esp.APP_DESC_OFFSET, 0x12345678)
    with pytest.raises(esp.AppDescSpecError, match="magic"):
        esp.parse_app_description(bytes(bad_magic_app))

    # Non-ESP magic and truncated app description
    with pytest.raises(esp.AppDescSpecError, match="too short"):
        esp.parse_app_description(b"\xe9\x00")
    with pytest.raises(esp.AppDescSpecError, match="not an ESP image"):
        esp.parse_app_description(b"\xff" * 0x120)


def _build_esp_image(
    segments: list[tuple[int, bytes]],
    *,
    chip_id: int = esp.ESP32_S3.image_chip_id,
    entry_addr: int = 0x40378000,
    hash_appended: bool = True,
) -> bytes:
    header = struct.pack(
        "<BBBBIB3sHBHH4sB",
        esp.ESP_IMAGE_MAGIC,
        len(segments),
        0x02,  # DIO
        0x20,  # 4MB / 40MHz
        entry_addr,
        0xEE,
        b"\x00\x00\x00",
        chip_id,
        0,
        0,
        0,
        b"\x00\x00\x00\x00",
        1 if hash_appended else 0,
    )
    body = bytearray(header)
    checksum = esp.ESP_IMAGE_CHECKSUM_SEED
    for load_addr, seg_data in segments:
        body.extend(struct.pack("<II", load_addr, len(seg_data)))
        body.extend(seg_data)
        for byte in seg_data:
            checksum ^= byte

    end_after_checksum = ((len(body) // 16) + 1) * 16
    pad_len = end_after_checksum - 1 - len(body)
    body.extend(b"\x00" * pad_len)
    body.append(checksum)
    if hash_appended:
        body.extend(hashlib.sha256(body).digest())
    return bytes(body)


def test_esp_chip_specs_and_verify_image() -> None:
    assert esp.esp_chip_by_name("ESP32") is esp.ESP32
    assert esp.esp_chip_by_name("ESP32-S3") is esp.ESP32_S3
    assert esp.esp_chip_by_id(0x0000) is esp.ESP32
    assert esp.esp_chip_by_id(0x0009) is esp.ESP32_S3
    assert esp.ESP32.bootloader_offset == 0x1000
    assert esp.ESP32_S3.bootloader_offset == 0x0000
    assert esp.ESP32_P4.bootloader_offset == 0x2000

    with pytest.raises(esp.EspSpecError):
        esp.esp_chip_by_name("ESP99")
    with pytest.raises(esp.EspSpecError):
        esp.esp_chip_by_id(0x9999)
    with pytest.raises(esp.EspSpecError, match="bool"):
        esp.esp_chip_by_id(True)

    # Valid image with SHA-256 trailer
    img_sha = _build_esp_image(
        [(0x3FC88000, b"\x11\x22\x33\x44\x55"), (0x40378000, b"\xaa\xbb\xcc\xdd")],
        chip_id=esp.ESP32_S3.image_chip_id,
        hash_appended=True,
    )
    assert esp.esp_image_length(img_sha + b"\xff" * 64) == len(img_sha)
    info = esp.verify_esp_image(img_sha + b"\xff" * 64)
    assert info.chip is esp.ESP32_S3
    assert info.segment_count == 2
    assert info.hash_appended is True
    assert info.image_length == len(img_sha)
    assert info.sha256 == img_sha[-32:]

    # Valid image without SHA-256 trailer (exact 16-byte checksum boundary)
    img_no_sha = _build_esp_image([(0x40080000, b"\x01" * 15)], chip_id=esp.ESP32.image_chip_id, hash_appended=False)
    info_no_sha = esp.verify_esp_image(img_no_sha)
    assert info_no_sha.chip is esp.ESP32
    assert info_no_sha.hash_appended is False
    assert info_no_sha.sha256 is None
    assert info_no_sha.image_length == len(img_no_sha)

    # Corrupt XOR checksum (flip segment byte without updating checksum)
    bad_xor = bytearray(img_no_sha)
    bad_xor[esp.ESP_IMAGE_HEADER_SIZE + esp.ESP_IMAGE_SEGMENT_HEADER_SIZE] ^= 0x01
    with pytest.raises(esp.EspImageSpecError, match="checksum mismatch"):
        esp.verify_esp_image(bad_xor)

    # Corrupt SHA-256 trailer
    bad_sha = bytearray(img_sha)
    bad_sha[-1] ^= 0x80
    with pytest.raises(esp.EspImageSpecError, match="SHA-256"):
        esp.verify_esp_image(bad_sha)

    # Truncated and bad magic
    with pytest.raises(esp.EspImageSpecError, match="truncated"):
        esp.esp_image_length(img_sha[:-1])
    with pytest.raises(esp.EspImageSpecError, match="magic"):
        esp.verify_esp_image(b"\x00" * 32)


def test_inspect_esp_full_image() -> None:
    app_seg = bytearray(0x100)
    struct.pack_into(
        "<II8x32s32s16s16s32s",
        app_seg,
        0,
        esp.APP_DESC_MAGIC,
        0,
        b"v1.2.3",
        b"slzb-fw",
        b"10:20:30",
        b"Dec 12 2026",
        b"v5.5.0",
    )
    bootloader = _build_esp_image([(0x3FCE0000, b"\x50" + b"\x00" * 31)], chip_id=esp.ESP32_S3.image_chip_id)
    app0_img = _build_esp_image([(0x3C000020, bytes(app_seg))], chip_id=esp.ESP32_S3.image_chip_id)
    pt_bytes = _standard_table_bytes()

    full = bytearray(b"\xff" * 0x12000)
    full[0x0000 : len(bootloader)] = bootloader
    full[esp.PARTITION_TABLE_OFFSET : esp.PARTITION_TABLE_OFFSET + len(pt_bytes)] = pt_bytes
    full[0x10000 : 0x10000 + len(app0_img)] = app0_img

    report = esp.inspect_esp_full_image(full)
    assert report.chip is esp.ESP32_S3
    assert report.bootloader_offset == 0x0000
    assert report.bootloader.image_length == len(bootloader)
    assert len(report.apps) == 1
    assert report.apps[0].partition.label == "app0"
    assert report.apps[0].app_description is not None
    assert report.apps[0].app_description.version == "v1.2.3"
    assert report.apps[0].app_description.project_name == "slzb-fw"

    # Explicit mismatched chip rejected
    with pytest.raises(esp.EspImageSpecError, match="chip_id"):
        esp.inspect_esp_full_image(full, chip=esp.ESP32_C3)
