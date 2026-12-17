# Copyright (c) 2026 SMLIGHT
# SPDX-License-Identifier: Apache-2.0

"""Pure-Python firmware image parsers, silicon memory maps, and bootloader wire framers."""

from __future__ import annotations

from importlib.metadata import version

from . import ash, backup, detect, efr32, esp, ezsp, mcuboot, mt, runtime, sbl, sbl_f2, slzb, spinel, xmodem
from .detect import FirmwareFormat, detect_format
from .efr32 import NabuCasaGblMetadata, normalize_nabucasa_fw_type, parse_nabucasa_gbl_metadata
from .sbl import MemoryRegion, SiliconMemoryMap, SiliconProfile

__version__ = version("wirespec")

__all__ = [
    "FirmwareFormat",
    "MemoryRegion",
    "NabuCasaGblMetadata",
    "SiliconMemoryMap",
    "SiliconProfile",
    "__version__",
    "ash",
    "backup",
    "detect",
    "detect_format",
    "efr32",
    "esp",
    "ezsp",
    "mcuboot",
    "mt",
    "normalize_nabucasa_fw_type",
    "parse_nabucasa_gbl_metadata",
    "runtime",
    "sbl",
    "sbl_f2",
    "slzb",
    "spinel",
    "xmodem",
]
