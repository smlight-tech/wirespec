# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Tests for wirespec.sbl_f2 (TI SimpleLink F2 memory maps, register decoders, CCFG validation)."""

from __future__ import annotations

import importlib.metadata

import pytest

import wirespec
from wirespec import sbl, sbl_f2


def test_package_exports_and_profile_conformance() -> None:
    assert isinstance(wirespec.__version__, str)
    assert bool(wirespec.__version__)
    assert wirespec.__version__ == importlib.metadata.version("wirespec")
    assert wirespec.sbl_f2 is sbl_f2
    assert isinstance(sbl_f2.CC2652P7, sbl.SiliconProfile)
    assert isinstance(sbl_f2.CC2674P10, sbl.SiliconProfile)
    assert sbl_f2.encode_packet is sbl.encode_packet
    assert sbl_f2.decode_packet is sbl.decode_packet
    assert sbl_f2.encode_sync is sbl.encode_sync
    assert sbl_f2.SblDeframer is sbl.SblDeframer


def test_chip_specs_and_lookups() -> None:
    assert sbl_f2.CC2652P.wafer_id == 0xBB41
    assert sbl_f2.CC2652P.m33 is False
    assert sbl_f2.CC2652P.flash_size == 352 * 1024
    assert sbl_f2.CC2652P.bl_config_addr == 352 * 1024 - 0x28
    assert sbl_f2.CC2652P.bl_config_mmio_addr == 0x50004FD8
    assert sbl_f2.CC2652P.erase_conf_addr == 352 * 1024 - 0x24
    assert sbl_f2.CC2652P.erase_conf_1_addr is None
    assert sbl_f2.CC2652P.image_valid_conf_addr == 352 * 1024 - 0x14
    assert sbl_f2.CC2652P.ieee_mac_flash_addr == 352 * 1024 - 0x38
    assert sbl_f2.CC2652P.ieee_mac_mmio_addr == 0x50004FC8
    assert sbl_f2.CC2652P.icepick_device_id_addr == 0x50001318
    assert sbl_f2.CC2652P.user_id_addr == 0x50001294
    assert sbl_f2.CC2652P.misc_conf_1_addr == 0x500010A0
    assert sbl_f2.CC2652P.primary_ieee_addr == 0x500012F0
    assert sbl_f2.CC2652P.flash_size_reg_addr == 0x4003002C
    assert sbl_f2.CC2652P.write_protect_addrs == (
        352 * 1024 - 0x10,
        352 * 1024 - 0x0C,
        352 * 1024 - 0x08,
        352 * 1024 - 0x04,
    )
    assert sbl_f2.CC2652P.regions == (sbl.MemoryRegion("flash", 0, 352 * 1024),)
    assert sbl_f2.CC2652P.flash_regions == (("flash", 0, 352 * 1024),)

    assert sbl_f2.CC2652P7.wafer_id == 0xBB77
    assert sbl_f2.CC2652P7.flash_size == 704 * 1024
    assert sbl_f2.CC1352P7.flash_size == 704 * 1024

    assert sbl_f2.CC2674P10.wafer_id == 0xBB78
    assert sbl_f2.CC2674P10.m33 is True
    assert sbl_f2.CC2674P10.flash_size == 1024 * 1024
    assert sbl_f2.CC2674P10.bl_config_addr == 0x50000028
    assert sbl_f2.CC2674P10.bl_config_mmio_addr == 0x50000028
    assert sbl_f2.CC2674P10.erase_conf_addr == 0x5000002C
    assert sbl_f2.CC2674P10.erase_conf_1_addr == 0x50000030
    assert sbl_f2.CC2674P10.image_valid_conf_addr == 0x50000040
    assert sbl_f2.CC2674P10.ieee_mac_flash_addr == 0x50000018
    assert sbl_f2.CC2674P10.ieee_mac_mmio_addr == 0x50000018
    assert sbl_f2.CC2674P10.icepick_device_id_addr == 0x50000B18
    assert sbl_f2.CC2674P10.flash_size_reg_addr == 0x5803002C
    assert sbl_f2.CC2674P10.write_protect_addrs == (0x50000044, 0x50000048, 0x5000004C, 0x50000050)
    assert sbl_f2.CC2674P10.regions == (
        sbl.MemoryRegion("flash", 0, 1024 * 1024),
        sbl.MemoryRegion("ccfg", 0x50000000, 0x800),
    )
    assert sbl_f2.CC2674P10.flash_regions == (("flash", 0, 1024 * 1024), ("ccfg", 0x50000000, 0x800))

    assert sbl_f2.ti_chip_by_name("CC1354P10") is sbl_f2.CC1354P10
    assert sbl_f2.TI_CHIPS_BY_NAME["CC2652P7"] is sbl_f2.CC2652P7
    assert sbl_f2.ti_chips_by_wafer_id(0xBB77) == (sbl_f2.CC1352P7, sbl_f2.CC2652P7)
    assert sbl_f2.TI_CHIPS_BY_WAFER_ID[0xBB78] == (sbl_f2.CC1354P10, sbl_f2.CC2674P10)

    assert sbl.contains_range(sbl_f2.CC2674P10, 0x50000000, 0x800) is True
    assert sbl.contains_range(sbl_f2.CC2652P7, 0x50000000, 0x800) is False

    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.ti_chip_by_name("UNKNOWN")
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.ti_chips_by_wafer_id(0xDEAD)


def test_register_decoders() -> None:
    assert sbl_f2.Fcfg1Offset.MISC_CONF_1 == sbl_f2.FCFG1_MISC_CONF_1_OFFSET
    assert sbl_f2.Fcfg1Offset.USER_ID == sbl_f2.FCFG1_USER_ID_OFFSET
    assert sbl_f2.Fcfg1Offset.MAC_15_4_0 == sbl_f2.FCFG1_MAC_15_4_0_OFFSET
    assert sbl_f2.Fcfg1Offset.MAC_15_4_1 == sbl_f2.FCFG1_MAC_15_4_1_OFFSET
    assert sbl_f2.Fcfg1Offset.ICEPICK_DEVICE_ID == sbl_f2.FCFG1_ICEPICK_DEVICE_ID_OFFSET

    ice_from_int = sbl_f2.decode_icepick_device_id(0x3BB4102F)
    ice_from_bytes = sbl_f2.decode_icepick_device_id(b"\x2f\x10\xb4\x3b")
    assert ice_from_int == ice_from_bytes
    assert sbl_f2.decode_icepick_device_id(bytearray(b"\x2f\x10\xb4\x3b")) == ice_from_int
    assert ice_from_int == sbl_f2.IcepickDeviceId(manufacturer_id=0x02F, wafer_id=0xBB41, pg_rev=3)

    ice_m33 = sbl_f2.decode_icepick_device_id(0x1BB7802F)
    assert ice_m33 == sbl_f2.IcepickDeviceId(manufacturer_id=0x02F, wafer_id=0xBB78, pg_rev=1)

    raw_uid = (2 << 28) | (0 << 26) | (1 << 25) | (1 << 23) | (5 << 19) | (2 << 16) | (0x5 << 12)
    uid = sbl_f2.decode_user_id(raw_uid.to_bytes(4, "little"))
    assert uid == sbl_f2.UserId(pg_rev=2, ver=0, pa=True, cc13=True, sequence=5, package=2, protocols=0x5)

    assert sbl_f2.decode_flash_size(44, m33=False, page_size=8192) == 352 * 1024
    assert sbl_f2.decode_flash_size((88).to_bytes(4, "little"), m33=False, page_size=8192) == 704 * 1024
    assert sbl_f2.decode_flash_size(0x00000200, m33=True, page_size=2048) == 1024 * 1024
    # SECTORS[7:0]=0xA0, bit 7 set
    assert sbl_f2.decode_flash_size(0xA0, m33=False, page_size=8192) == 1280 * 1024
    # bits 31:8 set, must be masked off
    assert sbl_f2.decode_flash_size(0xFFFFFF2C, m33=False, page_size=8192) == 352 * 1024
    # SECTORS[9:7]=4, bits 31:10 and 6:0 set
    assert sbl_f2.decode_flash_size(0xFFFFFE7F, m33=True, page_size=2048) == 1024 * 1024

    bl = sbl_f2.decode_bl_config(b"\xc5\x0f\x00\xc5")
    assert bl == sbl_f2.BlConfig(bootloader_enable=0xC5, bl_level=0, bl_pin_number=15, bl_enable=0xC5)

    ec = sbl_f2.decode_erase_conf(0x00000101)
    assert ec == sbl_f2.EraseConf(chip_erase_dis_n=1, bank_erase_dis_n=1)

    ec1 = sbl_f2.decode_erase_conf_1(b"\x01\x00\x00\x00")
    assert ec1 == sbl_f2.EraseConf1(weprot_ccfg_n=1)

    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_icepick_device_id(b"\x00\x01\x02")
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_user_id(True)
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_flash_size(0x1_0000_0000, m33=False, page_size=8192)
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_flash_size(44, m33=False, page_size=0)


def test_decode_cpuid() -> None:
    assert sbl_f2.CPU_SCB_CPUID_ADDR == 0xE000ED00
    assert sbl_f2.ARM_CPUID_IMPLEMENTER == 0x41
    assert sbl_f2.ARM_CPUID_PARTNO_CM3 == 0xC23
    assert sbl_f2.ARM_CPUID_PARTNO_CM4 == 0xC24
    assert sbl_f2.ARM_CPUID_PARTNO_CM33 == 0xD21

    cm4_from_int = sbl_f2.decode_cpuid(0x410FC241)
    assert cm4_from_int == sbl_f2.CpuId(
        implementer=0x41,
        partno=0xC24,
        is_m33=False,
        variant=0,
        revision=1,
    )
    assert cm4_from_int.implementer == 0x41
    assert cm4_from_int.partno == 0xC24
    assert cm4_from_int.is_m33 is False
    assert cm4_from_int.variant == 0
    assert cm4_from_int.revision == 1
    assert sbl_f2.decode_cpuid(b"\x41\xc2\x0f\x41") == cm4_from_int
    assert sbl_f2.decode_cpuid(bytearray(b"\x41\xc2\x0f\x41")) == cm4_from_int

    cm33_from_int = sbl_f2.decode_cpuid(0x410FD214)
    assert cm33_from_int == sbl_f2.CpuId(
        implementer=0x41,
        partno=0xD21,
        is_m33=True,
        variant=0,
        revision=4,
    )
    assert cm33_from_int.implementer == 0x41
    assert cm33_from_int.partno == 0xD21
    assert cm33_from_int.is_m33 is True
    assert cm33_from_int.variant == 0
    assert cm33_from_int.revision == 4
    assert sbl_f2.decode_cpuid(b"\x14\xd2\x0f\x41") == cm33_from_int

    cm3 = sbl_f2.decode_cpuid(b"\x31\xc2\x0f\x41")
    assert cm3 == sbl_f2.CpuId(
        implementer=0x41,
        partno=0xC23,
        is_m33=False,
        variant=0,
        revision=1,
    )
    assert sbl_f2.decode_cpuid(0x410FC231) == cm3

    variant_cm4 = sbl_f2.decode_cpuid(0x412FC243)
    assert variant_cm4 == sbl_f2.CpuId(
        implementer=0x41,
        partno=0xC24,
        is_m33=False,
        variant=2,
        revision=3,
    )

    for bad_cpuid in (
        0x00000000,
        0xFFFFFFFF,
        0x420FC241,
        b"\x41\xc2\x0f\x42",
        0x410FC200,
        0x410FD200,
        b"",
        b"\x41\xc2\x0f",
        b"\x41\xc2\x0f\x41\x00",
        True,
        0x1_0000_0000,
    ):
        with pytest.raises(sbl_f2.TiSpecError) as exc_info:
            sbl_f2.decode_cpuid(bad_cpuid)
        assert isinstance(exc_info.value, ValueError)


def test_validate_ccfg_m4f_and_m33() -> None:
    bl_ok = (0xC5 << 24) | (1 << 16) | (15 << 8) | 0xC5
    wp_ok = (0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)

    status_m4f = sbl_f2.validate_ccfg(
        sbl_f2.CC2652P7,
        bl_config=bl_ok.to_bytes(4, "little"),
        erase_conf=0x00000101,
        image_valid_conf=0x00000000,
        write_protect_words=wp_ok,
        expected_bl_pin=15,
        expected_bl_level=1,
    )
    assert status_m4f.bl_config.bl_pin_number == 15
    assert status_m4f.erase_conf_1 is None
    assert status_m4f.image_valid_conf == 0

    status_m33 = sbl_f2.validate_ccfg(
        sbl_f2.CC2674P10,
        bl_config=bl_ok,
        erase_conf=0x00000101,
        erase_conf_1=0x00000001,
        image_valid_conf=0x00000100,
        write_protect_words=wp_ok,
    )
    assert status_m33.erase_conf_1 == sbl_f2.EraseConf1(weprot_ccfg_n=1)

    with pytest.raises(sbl_f2.CcfgValidationError, match="BL_CONFIG"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=(0xFF << 24) | 0xC5,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=wp_ok,
        )

    with pytest.raises(sbl_f2.CcfgValidationError, match="BL_CONFIG"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=(0xC5 << 24) | 0xFF,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=wp_ok,
        )

    with pytest.raises(sbl_f2.CcfgValidationError, match="BL_PIN_NUMBER"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=bl_ok,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=wp_ok,
            expected_bl_pin=14,
        )
    with pytest.raises(sbl_f2.CcfgValidationError, match="BL_LEVEL"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=bl_ok,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=wp_ok,
            expected_bl_level=0,
        )

    with pytest.raises(sbl_f2.CcfgValidationError, match="BANK_ERASE_DIS_N"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=bl_ok,
            erase_conf=0x0100,
            image_valid_conf=0,
            write_protect_words=wp_ok,
        )

    with pytest.raises(sbl_f2.CcfgValidationError, match="ERASE_CONF_1"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2674P10,
            bl_config=bl_ok,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=wp_ok,
        )
    with pytest.raises(sbl_f2.CcfgValidationError, match="WEPROT_CCFG_N"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2674P10,
            bl_config=bl_ok,
            erase_conf=0x0101,
            erase_conf_1=0,
            image_valid_conf=0,
            write_protect_words=wp_ok,
        )

    with pytest.raises(sbl_f2.CcfgValidationError, match="write-protect words"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=bl_ok,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=(0xFFFFFFFF, 0xFFFFFFFF),
        )
    with pytest.raises(sbl_f2.CcfgValidationError, match="write-protect word"):
        sbl_f2.validate_ccfg(
            sbl_f2.CC2652P7,
            bl_config=bl_ok,
            erase_conf=0x0101,
            image_valid_conf=0,
            write_protect_words=(0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF),
        )

    for bad_ivc in (0xFFFFFFFF, sbl_f2.CC2652P7.flash_size, 0x00000040):
        with pytest.raises(sbl_f2.CcfgValidationError, match="IMAGE_VALID_CONF"):
            sbl_f2.validate_ccfg(
                sbl_f2.CC2652P7,
                bl_config=bl_ok,
                erase_conf=0x0101,
                image_valid_conf=bad_ivc,
                write_protect_words=wp_ok,
            )


def test_f2_sbl_commands_and_framing() -> None:
    expected_with_data = frozenset(
        {
            sbl_f2.SblCommand.GET_STATUS,
            sbl_f2.SblCommand.CRC32,
            sbl_f2.SblCommand.GET_CHIP_ID,
            sbl_f2.SblCommand.MEMORY_READ,
        }
    )
    assert set(sbl_f2.SBL_COMMANDS_WITH_DATA) == expected_with_data
    assert sbl_f2.SblCommand.DOWNLOAD_CRC.value == 0x2F
    assert sbl_f2.encode_sync() == b"\x55\x55"
    assert sbl_f2.encode_packet(sbl_f2.SblCommand.PING) == b"\x03\x20\x20"

    frame = sbl_f2.encode_packet(sbl_f2.SblCommand.SEND_DATA, b"\x01\x02\x03")
    assert frame == bytes([6, (0x24 + 1 + 2 + 3) & 0xFF, 0x24, 1, 2, 3])
    payload, consumed = sbl_f2.decode_packet(b"\x00\x00" + frame + b"\x99")
    assert payload == b"\x24\x01\x02\x03"
    assert consumed == 2 + len(frame)

    deframer = sbl_f2.SblDeframer()
    assert deframer.feed(b"\x00" + sbl_f2.encode_packet(sbl_f2.SblStatus.SUCCESS)) == [b"\x40"]


def test_has_ihex_eof() -> None:
    assert sbl_f2.has_ihex_eof(b":020000040000FA\r\n:00000001FF\r\n") is True
    assert sbl_f2.has_ihex_eof(bytearray(b":020000040000FA\r\n:00000001FF\r\n")) is True
    assert sbl_f2.has_ihex_eof(b":020000040000fa\n:00000001ff\n") is True
    assert sbl_f2.has_ihex_eof(b":020000040000FA\n") is False
    assert sbl_f2.has_ihex_eof(b"not-a-record :00000001FF\n") is False
    assert sbl_f2.has_ihex_eof(b"\xff\xfe:00000001FF\n") is False


def test_resolve_chip_spec_package_and_pg_rev() -> None:
    assert sbl_f2.TI_MANUFACTURER_ID == 0x02F
    assert sbl_f2.LEGACY_CC26X0_WAFER_ID == 0xB99A
    assert sbl_f2.LEGACY_CC13X0_WAFER_ID == 0xB9BE
    assert sbl_f2.LEGACY_PAGE_SIZE == 4096

    # Single-chip wafer ID
    assert sbl_f2.resolve_chip_spec(0xBB41, cc13=False) is sbl_f2.CC2652P
    assert sbl_f2.resolve_chip_spec(0xBB41, cc13=True) is sbl_f2.CC2652P

    # Shared wafer IDs disambiguated by cc13 flag
    assert sbl_f2.resolve_chip_spec(0xBB77, cc13=False) is sbl_f2.CC2652P7
    assert sbl_f2.resolve_chip_spec(0xBB77, cc13=True) is sbl_f2.CC1352P7
    assert sbl_f2.resolve_chip_spec(0xBB78, cc13=False) is sbl_f2.CC2674P10
    assert sbl_f2.resolve_chip_spec(0xBB78, cc13=True) is sbl_f2.CC1354P10
    assert sbl_f2.resolve_chip_spec(0xDEAD) is None

    with pytest.raises(sbl_f2.TiSpecError, match="bool"):
        sbl_f2.resolve_chip_spec(True)

    # Package names
    assert sbl_f2.decode_package_name(0x00) == "4x4mm"
    assert sbl_f2.decode_package_name(0x02) == "7x7mm"
    assert sbl_f2.decode_package_name(0x05) == "7x7mm Q1"
    assert sbl_f2.decode_package_name(0x07) == "0x7"
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_package_name(-1)

    # PG rev formatting: M33, CC26x2, and legacy CC26x0
    assert sbl_f2.format_pg_rev(sbl_f2.CC2674P10, 0xBB78, 0, 0xFF) == "PG1.0"
    assert sbl_f2.format_pg_rev(sbl_f2.CC1354P10, 0xBB78, 1, 2) == "PG2.2"
    assert sbl_f2.format_pg_rev(sbl_f2.CC2652P7, 0xBB77, 0, 0xFF) == "PG1.0"
    assert sbl_f2.format_pg_rev(sbl_f2.CC2652P7, 0xBB77, 1, 0) == "PG1.1"
    assert sbl_f2.format_pg_rev(sbl_f2.CC2652P7, 0xBB77, 3, 1) == "PG2.1"
    assert sbl_f2.format_pg_rev(None, sbl_f2.LEGACY_CC26X0_WAFER_ID, 1, 0) == "PG1.0"
    assert sbl_f2.format_pg_rev(None, sbl_f2.LEGACY_CC26X0_WAFER_ID, 3, 0) == "PG2.0"
    assert sbl_f2.format_pg_rev(None, sbl_f2.LEGACY_CC26X0_WAFER_ID, 7, 0) == "PG2.1"
    assert sbl_f2.format_pg_rev(None, sbl_f2.LEGACY_CC26X0_WAFER_ID, 8, 1) == "PG2.3"
    assert sbl_f2.format_pg_rev(None, sbl_f2.LEGACY_CC26X0_WAFER_ID, 0x0B, 12) == "R2 PG2.2"

    # SBL status formatting
    assert sbl_f2.format_sbl_status(sbl_f2.SblStatus.SUCCESS) == "SUCCESS (0x40)"
    assert sbl_f2.format_sbl_status(0x99) == "UNKNOWN (0x99)"
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.format_sbl_status(0x100)


def test_sbl_command_payload_encoders_and_decoders() -> None:
    assert sbl_f2.encode_download_payload(0x00001000, 0x00000100) == bytes.fromhex("0000100000000100")
    with pytest.raises(sbl_f2.TiSpecError, match="4-byte aligned"):
        sbl_f2.encode_download_payload(0x00001002, 4)
    with pytest.raises(sbl_f2.TiSpecError, match="multiple of 4"):
        sbl_f2.encode_download_payload(0x00001000, 0)

    assert sbl_f2.encode_sector_erase_payload(0x50000000) == bytes.fromhex("50000000")
    assert sbl_f2.encode_crc32_payload(0x00000000, 0x00058000) == bytes.fromhex("000000000005800000000000")
    with pytest.raises(sbl_f2.TiSpecError, match="positive"):
        sbl_f2.encode_crc32_payload(0, 0)

    assert sbl_f2.encode_memory_read_payload(0xE000ED00, 1, access_width=1) == bytes.fromhex("e000ed000101")
    assert sbl_f2.encode_memory_read_payload(0x50001000, 253, access_width=0) == bytes.fromhex("5000100000fd")
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.encode_memory_read_payload(0x50001000, 64, access_width=1)
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.encode_memory_read_payload(0x50001000, 1, access_width=2)

    assert sbl_f2.encode_memory_write_payload(0x20000000, b"\x01\x02\x03\x04", access_width=1) == bytes.fromhex(
        "200000000101020304"
    )
    with pytest.raises(sbl_f2.TiSpecError, match="multiple of 4"):
        sbl_f2.encode_memory_write_payload(0x20000000, b"\x01\x02", access_width=1)

    assert sbl_f2.encode_set_ccfg_payload(0x0000000B, 0xC5FE0D00) == bytes.fromhex("0000000bc5fe0d00")
    assert sbl_f2.encode_secondary_ieee(0x00124B0012345678) == bytes.fromhex("78563412004b1200")
    assert sbl_f2.decode_chip_id(bytes.fromhex("3bb4102f")) == 0x3BB4102F
    assert sbl_f2.decode_crc32_response(bytes.fromhex("deadbeef")) == 0xDEADBEEF
    with pytest.raises(sbl_f2.TiSpecError):
        sbl_f2.decode_chip_id(b"\x00\x01")
