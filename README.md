<!-- Copyright (c) 2026 SMLIGHT -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# wirespec

Zero-dependency, pure-Python firmware image parsers, silicon memory maps, and bootloader/radio wire codecs derived from public vendor specifications.

| Module | Scope |
|---|---|
| `wirespec.detect` | Firmware container and binary format detection |
| `wirespec.sbl` | Generic Serial Bootloader (SBL) framing and silicon memory profiles |
| `wirespec.sbl_f2` | TI SimpleLink CC13xx/CC26xx memory maps, CCFG validation, and SBL commands |
| `wirespec.efr32` | Silicon Labs EFR32 Series 2 memory maps and GBLv3 image validation |
| `wirespec.esp` | Espressif ESP-IDF image/partition parsers and ROM/stub bootloader codecs |
| `wirespec.mcuboot` | MCUboot image header and TLV parser/validator |
| `wirespec.xmodem` | XMODEM-CRC16 framing for Gecko Bootloader uploads |
| `wirespec.ash` | Silicon Labs ASHv2 serial framing |
| `wirespec.ezsp` | Silicon Labs EZSP probe, bootloader, and token codecs |
| `wirespec.mt` | TI Z-Stack Monitor and Test (MT) serial framing |
| `wirespec.spinel` | OpenThread Spinel and HDLC-Lite framing |
| `wirespec.runtime` | ZeroStack multi-mode runtime selection contract |
| `wirespec.slzb` | SLZB-OS HTTP API request and response codecs |

## Installation

```bash
pip install wirespec
# or
uv add wirespec
```

## Development

```bash
uv sync --group dev
uv run ruff check src tests
uv run mypy --strict src tests
uv run pytest -q
```

## License

Copyright (c) 2026 SMLIGHT. Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
