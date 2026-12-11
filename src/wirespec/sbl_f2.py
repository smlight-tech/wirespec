# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""TI SimpleLink CC13xx/CC26xx (F2) public memory maps, SBL commands, and CCFG validators.

Derived from public TI Technical Reference Manuals SWCU185, SWCU194, and SWRA466.
"""

from __future__ import annotations

from collections.abc import Buffer, Sequence
from dataclasses import dataclass
from enum import IntEnum
from typing import Final

from .sbl import (
    SBL_ACK,
    SBL_MAX_DATA_BYTES,
    SBL_MAX_PACKET_SIZE,
    SBL_NACK,
    SBL_SYNC,
    MemoryRegion,
    SblDeframer,
    SblError,
    SblPacketError,
    decode_packet,
    encode_packet,
    encode_sync,
    sbl_checksum,
)

__all__ = [
    "ARM_CPUID_IMPLEMENTER",
    "ARM_CPUID_PARTNO_CM3",
    "ARM_CPUID_PARTNO_CM4",
    "ARM_CPUID_PARTNO_CM33",
    "BL_ENABLE_VALUE",
    "CC1352P7",
    "CC1354P10",
    "CC2652P",
    "CC2652P7",
    "CC2674P10",
    "CPU_SCB_CPUID_ADDR",
    "FCFG1_ICEPICK_DEVICE_ID_OFFSET",
    "FCFG1_MAC_15_4_0_OFFSET",
    "FCFG1_MAC_15_4_1_OFFSET",
    "FCFG1_MISC_CONF_1_OFFSET",
    "FCFG1_USER_ID_OFFSET",
    "FLASH_SIZE_OFFSET",
    "SBL_ACK",
    "SBL_COMMANDS_WITH_DATA",
    "SBL_CRC32_MIN_BYTES",
    "SBL_CRC32_SHORT_SENTINEL",
    "SBL_MAX_DATA_BYTES",
    "SBL_MAX_PACKET_SIZE",
    "SBL_MAX_READ_BYTES_8BIT",
    "SBL_MAX_READ_WORDS",
    "SBL_NACK",
    "SBL_SYNC",
    "TI_CHIPS_BY_NAME",
    "TI_CHIPS_BY_WAFER_ID",
    "BlConfig",
    "CcfgStatus",
    "CcfgValidationError",
    "CpuId",
    "EraseConf",
    "EraseConf1",
    "Fcfg1Offset",
    "IcepickDeviceId",
    "MemoryRegion",
    "SblCommand",
    "SblDeframer",
    "SblError",
    "SblPacketError",
    "SblStatus",
    "TiChipSpec",
    "TiSpecError",
    "UserId",
    "decode_bl_config",
    "decode_cpuid",
    "decode_erase_conf",
    "decode_erase_conf_1",
    "decode_flash_size",
    "decode_icepick_device_id",
    "decode_packet",
    "decode_user_id",
    "encode_packet",
    "encode_sync",
    "has_ihex_eof",
    "sbl_checksum",
    "ti_chip_by_name",
    "ti_chips_by_wafer_id",
    "validate_ccfg",
]


class TiSpecError(SblError):
    """Base error for TI SimpleLink F2 wire and register specifications."""


class CcfgValidationError(TiSpecError):
    """CCFG settings violate safe bootloader or flash access constraints."""


class SblCommand(IntEnum):
    """TI CC13xx/CC26xx ROM Serial Bootloader command opcodes (SWRA466)."""

    PING = 0x20
    DOWNLOAD = 0x21
    GET_STATUS = 0x23
    SEND_DATA = 0x24
    RESET = 0x25
    SECTOR_ERASE = 0x26
    CRC32 = 0x27
    GET_CHIP_ID = 0x28
    MEMORY_READ = 0x2A
    MEMORY_WRITE = 0x2B
    BANK_ERASE = 0x2C
    SET_CCFG = 0x2D
    DOWNLOAD_CRC = 0x2F
    SYNCH = 0x55


class SblStatus(IntEnum):
    """TI ROM Serial Bootloader GET_STATUS response codes (SWRA466)."""

    SUCCESS = 0x40
    UNKNOWN_CMD = 0x41
    INVALID_CMD = 0x42
    INVALID_ADR = 0x43
    FLASH_FAIL = 0x44


SBL_MAX_READ_WORDS: Final = 63
SBL_MAX_READ_BYTES_8BIT: Final = 253
SBL_CRC32_MIN_BYTES: Final = 9
SBL_CRC32_SHORT_SENTINEL: Final = 0xFFFFFFFF

SBL_COMMANDS_WITH_DATA: Final[frozenset[SblCommand]] = frozenset(
    {
        SblCommand.GET_STATUS,
        SblCommand.CRC32,
        SblCommand.GET_CHIP_ID,
        SblCommand.MEMORY_READ,
    }
)


class Fcfg1Offset(IntEnum):
    """TI FCFG1 register offsets (SWCU185/SWCU194)."""

    MISC_CONF_1 = 0x00A0
    USER_ID = 0x0294
    MAC_15_4_0 = 0x02F0
    MAC_15_4_1 = 0x02F4
    ICEPICK_DEVICE_ID = 0x0318


FCFG1_MISC_CONF_1_OFFSET: Final = Fcfg1Offset.MISC_CONF_1
FCFG1_USER_ID_OFFSET: Final = Fcfg1Offset.USER_ID
FCFG1_MAC_15_4_0_OFFSET: Final = Fcfg1Offset.MAC_15_4_0
FCFG1_MAC_15_4_1_OFFSET: Final = Fcfg1Offset.MAC_15_4_1
FCFG1_ICEPICK_DEVICE_ID_OFFSET: Final = Fcfg1Offset.ICEPICK_DEVICE_ID

FLASH_SIZE_OFFSET: Final = 0x002C
BL_ENABLE_VALUE: Final = 0xC5

_M33_CCFG_BASE: Final = 0x50000000

CPU_SCB_CPUID_ADDR: Final = 0xE000ED00
ARM_CPUID_IMPLEMENTER: Final = 0x41
ARM_CPUID_PARTNO_CM3: Final = 0xC23
ARM_CPUID_PARTNO_CM4: Final = 0xC24
ARM_CPUID_PARTNO_CM33: Final = 0xD21
_KNOWN_ARM_CPUID_PARTNOS: Final[frozenset[int]] = frozenset(
    {ARM_CPUID_PARTNO_CM3, ARM_CPUID_PARTNO_CM4, ARM_CPUID_PARTNO_CM33}
)


@dataclass(frozen=True)
class TiChipSpec:
    """Public memory map specification for a TI CC13xx/CC26xx (F2) MCU."""

    name: str
    wafer_id: int
    m33: bool
    flash_size: int
    page_size: int
    fcfg1_base: int
    ccfg_base: int
    ccfg_size: int
    ccfg_offset: int
    ccfg_start: int
    flash_regs_base: int

    @property
    def icepick_device_id_addr(self) -> int:
        return self.fcfg1_base + FCFG1_ICEPICK_DEVICE_ID_OFFSET

    @property
    def user_id_addr(self) -> int:
        return self.fcfg1_base + FCFG1_USER_ID_OFFSET

    @property
    def misc_conf_1_addr(self) -> int:
        return self.fcfg1_base + FCFG1_MISC_CONF_1_OFFSET

    @property
    def primary_ieee_addr(self) -> int:
        return self.fcfg1_base + FCFG1_MAC_15_4_0_OFFSET

    @property
    def flash_size_reg_addr(self) -> int:
        return self.flash_regs_base + FLASH_SIZE_OFFSET

    @property
    def bl_config_addr(self) -> int:
        return _M33_CCFG_BASE + 0x28 if self.m33 else self.flash_size - 0x28

    @property
    def bl_config_mmio_addr(self) -> int:
        return self.ccfg_base + self.ccfg_offset + 0x28

    @property
    def erase_conf_addr(self) -> int:
        return _M33_CCFG_BASE + 0x2C if self.m33 else self.flash_size - 0x24

    @property
    def erase_conf_1_addr(self) -> int | None:
        return _M33_CCFG_BASE + 0x30 if self.m33 else None

    @property
    def image_valid_conf_addr(self) -> int:
        return _M33_CCFG_BASE + 0x40 if self.m33 else self.flash_size - 0x14

    @property
    def ieee_mac_flash_addr(self) -> int:
        return _M33_CCFG_BASE + 0x18 if self.m33 else self.flash_size - 0x38

    @property
    def ieee_mac_mmio_addr(self) -> int:
        return self.ccfg_base + self.ccfg_offset + 0x18

    @property
    def write_protect_addrs(self) -> tuple[int, int, int, int]:
        if self.m33:
            return (
                _M33_CCFG_BASE + 0x44,
                _M33_CCFG_BASE + 0x48,
                _M33_CCFG_BASE + 0x4C,
                _M33_CCFG_BASE + 0x50,
            )

        return (
            self.flash_size - 0x10,
            self.flash_size - 0x0C,
            self.flash_size - 0x08,
            self.flash_size - 0x04,
        )

    @property
    def regions(self) -> tuple[MemoryRegion, ...]:
        main = MemoryRegion("flash", 0, self.flash_size)
        if self.m33:
            return (main, MemoryRegion("ccfg", self.ccfg_base, self.ccfg_size))

        return (main,)

    @property
    def flash_regions(self) -> tuple[tuple[str, int, int], ...]:
        return tuple((r.name, r.address, r.size) for r in self.regions)


CC2652P: Final = TiChipSpec(
    name="CC2652P",
    wafer_id=0xBB41,
    m33=False,
    flash_size=352 * 1024,
    page_size=8192,
    fcfg1_base=0x50001000,
    ccfg_base=0x50003000,
    ccfg_size=0x2000,
    ccfg_offset=0x1FB0,
    ccfg_start=0x1FA8,
    flash_regs_base=0x40030000,
)

CC1352P7: Final = TiChipSpec(
    name="CC1352P7",
    wafer_id=0xBB77,
    m33=False,
    flash_size=704 * 1024,
    page_size=8192,
    fcfg1_base=0x50001000,
    ccfg_base=0x50003000,
    ccfg_size=0x2000,
    ccfg_offset=0x1FB0,
    ccfg_start=0x1FA8,
    flash_regs_base=0x40030000,
)

CC2652P7: Final = TiChipSpec(
    name="CC2652P7",
    wafer_id=0xBB77,
    m33=False,
    flash_size=704 * 1024,
    page_size=8192,
    fcfg1_base=0x50001000,
    ccfg_base=0x50003000,
    ccfg_size=0x2000,
    ccfg_offset=0x1FB0,
    ccfg_start=0x1FA8,
    flash_regs_base=0x40030000,
)

CC1354P10: Final = TiChipSpec(
    name="CC1354P10",
    wafer_id=0xBB78,
    m33=True,
    flash_size=1024 * 1024,
    page_size=2048,
    fcfg1_base=0x50000800,
    ccfg_base=0x50000000,
    ccfg_size=0x800,
    ccfg_offset=0x00,
    ccfg_start=0x00,
    flash_regs_base=0x58030000,
)

CC2674P10: Final = TiChipSpec(
    name="CC2674P10",
    wafer_id=0xBB78,
    m33=True,
    flash_size=1024 * 1024,
    page_size=2048,
    fcfg1_base=0x50000800,
    ccfg_base=0x50000000,
    ccfg_size=0x800,
    ccfg_offset=0x00,
    ccfg_start=0x00,
    flash_regs_base=0x58030000,
)

_ALL_CHIPS: Final[tuple[TiChipSpec, ...]] = (CC2652P, CC1352P7, CC2652P7, CC1354P10, CC2674P10)

TI_CHIPS_BY_NAME: Final[dict[str, TiChipSpec]] = {chip.name: chip for chip in _ALL_CHIPS}

TI_CHIPS_BY_WAFER_ID: Final[dict[int, tuple[TiChipSpec, ...]]] = {
    wafer_id: tuple(chip for chip in _ALL_CHIPS if chip.wafer_id == wafer_id)
    for wafer_id in dict.fromkeys(chip.wafer_id for chip in _ALL_CHIPS)
}


def ti_chip_by_name(name: str) -> TiChipSpec:
    """Look up a public TI F2 chip spec by exact part name."""
    chip = TI_CHIPS_BY_NAME.get(name)
    if chip is None:
        known = ", ".join(TI_CHIPS_BY_NAME)
        raise TiSpecError(f"unknown TI chip {name!r} (expected one of: {known})")

    return chip


def ti_chips_by_wafer_id(wafer_id: int) -> tuple[TiChipSpec, ...]:
    """Look up all public TI F2 chip specs sharing a wafer ID."""
    chips = TI_CHIPS_BY_WAFER_ID.get(wafer_id)
    if chips is None:
        raise TiSpecError(f"unknown TI wafer_id 0x{wafer_id:04X}")

    return chips


def _as_u32(raw: Buffer | int, field: str, exc_cls: type[TiSpecError] = TiSpecError) -> int:
    if isinstance(raw, bool):
        raise exc_cls(f"{field}: expected 32-bit int or 4 little-endian bytes, got bool")

    if isinstance(raw, int):
        if not 0 <= raw <= 0xFFFFFFFF:
            raise exc_cls(f"{field}: 0x{raw:X} is outside 32-bit unsigned range")
        return raw

    mv = memoryview(raw).cast("B")
    if len(mv) != 4:
        raise exc_cls(f"{field}: expected 4 bytes, got {len(mv)}")

    return int.from_bytes(mv, "little")


@dataclass(frozen=True)
class CpuId:
    """Decoded ARM Cortex-M CPU_SCB:CPUID register (0xE000ED00)."""

    implementer: int
    partno: int
    is_m33: bool
    variant: int = 0
    revision: int = 0


def decode_cpuid(raw: Buffer | int) -> CpuId:
    """Decode ARM Cortex-M CPU_SCB:CPUID from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "CPUID")
    implementer = (word >> 24) & 0xFF
    if implementer != ARM_CPUID_IMPLEMENTER:
        raise TiSpecError(
            f"CPUID: unexpected ARM implementer 0x{implementer:02X} (expected 0x{ARM_CPUID_IMPLEMENTER:02X})"
        )

    partno = (word >> 4) & 0xFFF
    if partno not in _KNOWN_ARM_CPUID_PARTNOS:
        known = ", ".join(f"0x{known_part:03X}" for known_part in sorted(_KNOWN_ARM_CPUID_PARTNOS))
        raise TiSpecError(f"CPUID: unknown ARM partno 0x{partno:03X} (expected one of: {known})")

    return CpuId(
        implementer=implementer,
        partno=partno,
        is_m33=partno == ARM_CPUID_PARTNO_CM33,
        variant=(word >> 20) & 0xF,
        revision=word & 0xF,
    )


@dataclass(frozen=True)
class IcepickDeviceId:
    """Decoded FCFG1:ICEPICK_DEVICE_ID register."""

    manufacturer_id: int
    wafer_id: int
    pg_rev: int


def decode_icepick_device_id(raw: Buffer | int) -> IcepickDeviceId:
    """Decode FCFG1:ICEPICK_DEVICE_ID from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "ICEPICK_DEVICE_ID")
    return IcepickDeviceId(
        manufacturer_id=word & 0xFFF,
        wafer_id=(word >> 12) & 0xFFFF,
        pg_rev=(word >> 28) & 0xF,
    )


@dataclass(frozen=True)
class UserId:
    """Decoded FCFG1:USER_ID register."""

    pg_rev: int
    ver: int
    pa: bool
    cc13: bool
    sequence: int
    package: int
    protocols: int


def decode_user_id(raw: Buffer | int) -> UserId:
    """Decode FCFG1:USER_ID from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "USER_ID")
    return UserId(
        pg_rev=(word >> 28) & 0xF,
        ver=(word >> 26) & 0x3,
        pa=bool((word >> 25) & 0x1),
        cc13=bool((word >> 23) & 0x1),
        sequence=(word >> 19) & 0xF,
        package=(word >> 16) & 0x7,
        protocols=(word >> 12) & 0xF,
    )


def decode_flash_size(raw: Buffer | int, *, m33: bool, page_size: int) -> int:
    """Decode FLASH:FLASH_SIZE into total main flash bytes."""
    if page_size <= 0:
        raise TiSpecError(f"page_size must be positive, got {page_size}")

    word = _as_u32(raw, "FLASH_SIZE")
    if m33:
        return ((word >> 7) & 0x7) * 256 * 1024

    return (word & 0xFF) * page_size


@dataclass(frozen=True)
class BlConfig:
    """Decoded CCFG:BL_CONFIG register."""

    bootloader_enable: int
    bl_level: int
    bl_pin_number: int
    bl_enable: int


def decode_bl_config(raw: Buffer | int) -> BlConfig:
    """Decode CCFG:BL_CONFIG from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "BL_CONFIG")
    return BlConfig(
        bootloader_enable=(word >> 24) & 0xFF,
        bl_level=(word >> 16) & 0x1,
        bl_pin_number=(word >> 8) & 0xFF,
        bl_enable=word & 0xFF,
    )


@dataclass(frozen=True)
class EraseConf:
    """Decoded CCFG:ERASE_CONF register."""

    chip_erase_dis_n: int
    bank_erase_dis_n: int


def decode_erase_conf(raw: Buffer | int) -> EraseConf:
    """Decode CCFG:ERASE_CONF from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "ERASE_CONF")
    return EraseConf(
        chip_erase_dis_n=(word >> 8) & 0x1,
        bank_erase_dis_n=word & 0x1,
    )


@dataclass(frozen=True)
class EraseConf1:
    """Decoded CCFG:ERASE_CONF_1 register (Cortex-M33 devices)."""

    weprot_ccfg_n: int


def decode_erase_conf_1(raw: Buffer | int) -> EraseConf1:
    """Decode CCFG:ERASE_CONF_1 from a 32-bit word or 4 little-endian bytes."""
    word = _as_u32(raw, "ERASE_CONF_1")
    return EraseConf1(weprot_ccfg_n=word & 0x1)


@dataclass(frozen=True)
class CcfgStatus:
    """Validated CCFG register summary."""

    bl_config: BlConfig
    erase_conf: EraseConf
    erase_conf_1: EraseConf1 | None
    image_valid_conf: int
    write_protect_words: tuple[int, ...]


def validate_ccfg(
    chip: TiChipSpec,
    *,
    bl_config: Buffer | int,
    erase_conf: Buffer | int,
    image_valid_conf: Buffer | int,
    write_protect_words: Sequence[Buffer | int],
    erase_conf_1: Buffer | int | None = None,
    expected_bl_pin: int | None = None,
    expected_bl_level: int | None = None,
) -> CcfgStatus:
    """Validate CCFG settings to prevent bootloader lockout or protected flash sectors."""
    try:
        bl = decode_bl_config(bl_config)
        ec = decode_erase_conf(erase_conf)
        ec1 = decode_erase_conf_1(erase_conf_1) if erase_conf_1 is not None else None
        image_valid = _as_u32(image_valid_conf, "IMAGE_VALID_CONF", CcfgValidationError)
        wp_words = tuple(
            _as_u32(word, f"WRITE_PROTECT[{idx}]", CcfgValidationError) for idx, word in enumerate(write_protect_words)
        )
    except TiSpecError as err:
        if isinstance(err, CcfgValidationError):
            raise
        raise CcfgValidationError(str(err)) from err

    if bl.bootloader_enable != BL_ENABLE_VALUE or bl.bl_enable != BL_ENABLE_VALUE:
        raise CcfgValidationError(
            f"{chip.name}: CCFG BL_CONFIG disables ROM bootloader or backdoor "
            f"(BOOTLOADER_ENABLE=0x{bl.bootloader_enable:02X}, BL_ENABLE=0x{bl.bl_enable:02X}, "
            f"expected 0x{BL_ENABLE_VALUE:02X})"
        )

    if expected_bl_pin is not None and bl.bl_pin_number != expected_bl_pin:
        raise CcfgValidationError(f"{chip.name}: BL_PIN_NUMBER is {bl.bl_pin_number}, expected {expected_bl_pin}")
    if expected_bl_level is not None and bl.bl_level != expected_bl_level:
        raise CcfgValidationError(f"{chip.name}: BL_LEVEL is {bl.bl_level}, expected {expected_bl_level}")

    if ec.bank_erase_dis_n != 1:
        raise CcfgValidationError(f"{chip.name}: ERASE_CONF.BANK_ERASE_DIS_N is {ec.bank_erase_dis_n}, expected 1")

    if chip.m33:
        if ec1 is None:
            raise CcfgValidationError(f"{chip.name}: ERASE_CONF_1 is required for M33 devices")
        if ec1.weprot_ccfg_n != 1:
            raise CcfgValidationError(f"{chip.name}: ERASE_CONF_1.WEPROT_CCFG_N is {ec1.weprot_ccfg_n}, expected 1")
    elif ec1 is not None and ec1.weprot_ccfg_n != 1:
        raise CcfgValidationError(f"{chip.name}: ERASE_CONF_1.WEPROT_CCFG_N is {ec1.weprot_ccfg_n}, expected 1")

    expected_wp_count = len(chip.write_protect_addrs)
    if len(wp_words) != expected_wp_count:
        raise CcfgValidationError(f"{chip.name}: expected {expected_wp_count} write-protect words, got {len(wp_words)}")

    for idx, word in enumerate(wp_words):
        if word != 0xFFFFFFFF:
            raise CcfgValidationError(f"{chip.name}: write-protect word {idx} is 0x{word:08X}, expected 0xFFFFFFFF")

    if image_valid >= chip.flash_size or (image_valid & 0x7F) != 0:
        raise CcfgValidationError(
            f"{chip.name}: IMAGE_VALID_CONF 0x{image_valid:08X} must be 128-byte aligned "
            f"within flash (< 0x{chip.flash_size:X})"
        )

    return CcfgStatus(
        bl_config=bl,
        erase_conf=ec,
        erase_conf_1=ec1,
        image_valid_conf=image_valid,
        write_protect_words=wp_words,
    )


def has_ihex_eof(data: Buffer) -> bool:
    """Verify that an ASCII Intel HEX image contains an explicit :00000001FF EOF record line."""
    try:
        text = bytes(memoryview(data).cast("B")).decode("ascii")
    except UnicodeDecodeError:
        return False

    return any(line.strip().upper() == ":00000001FF" for line in text.splitlines())
