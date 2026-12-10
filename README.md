<!-- Copyright (c) 2026 SMLIGHT -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# wirespec

Pure-Python firmware image parsers, silicon memory maps, and bootloader wire framers.

All definitions are derived from public vendor reference manuals and specifications:

- **`wirespec.sbl`**: Opcode-agnostic Serial Bootloader (SBL) wire framing and extensible silicon memory profiles
  - Wire framing (`SBL_SYNC`, `SBL_ACK`, `SBL_NACK`, `sbl_checksum`, `encode_sync`, `encode_packet`, `decode_packet`, `SblDeframer`)
  - Extensible memory-map boundary (`MemoryRegion`, `SiliconProfile`, `SiliconMemoryMap`, `find_region`, `contains_range`)
- **`wirespec.sbl_f2`**: Texas Instruments SimpleLink CC13xx/CC26xx (F2) (`SWCU185`, `SWCU194`, `SWRA466`)
  - Memory maps (`CC2652P`, `CC1352P7`, `CC2652P7`, `CC1354P10`, `CC2674P10`) implementing `SiliconProfile`
  - `FCFG1`, `FLASH`, and `CCFG` register decoders and lockout validator (`validate_ccfg`)
  - SBL command/status enums (`SblCommand`, `SblStatus`) and Intel HEX EOF verification (`has_ihex_eof`)
- **`wirespec.efr32`**: Silicon Labs Series 2 (`EFR32xG21-RM`, `EFR32xG24-RM`, `EFR32xG26-RM`, `UG489`)
  - Flash and bootloader region maps (`EFR32MG21`, `EFR32MG24`, `EFR32MG26`) implementing `SiliconProfile`
  - Gecko Bootloader v3 (`.gbl`) tag parser (`parse_gbl3_tags`) and chip/window validator (`validate_gbl3_for_chip`)
- **`wirespec.esp`**: Espressif ESP-IDF binary formats
  - Binary partition table parser (`parse_partition_table`)
  - `otadata` rollback state machine (`running_slot`, `target_slot`, `select_slot`)
  - `esp_app_desc_t` application descriptor parser (`parse_app_description`)
- **`wirespec.mcuboot`**: MCUboot image header and TLV parser/validator
  - `parse_mcuboot_header` and `parse_mcuboot_image` (protected/unprotected TLVs and SHA-256 verification)
- **`wirespec.detect`**: Firmware image container and format detector
  - `detect_format` / `FirmwareFormat` (`gbl3`, `mcuboot`, `mcumgr_zip`, `esp_app`, `esp_full`, `elf`, `ihex`, `raw_bin`)
- **`wirespec.mt`**: TI Z-Stack Monitor and Test (MT) serial framing (`0xFE` SOF, XOR FCS, `MtDeframer`, `SYS_PING` / `SYS_RESET_*` / MT RPC error codecs)
- **`wirespec.spinel`**: OpenThread Spinel and HDLC-Lite codec (`0x7E` / `0x7D` escaping, Reflected Kermit CRC-16 `0xF0B8`, packed uint varints, `HdlcDeframer`)
- **`wirespec.runtime`**: ZeroStack multi-mode runtime selection wire contract (`ZNP` ↔ `OT_RCP` / `Spinel` / `ZR` over `SYS_ZS_CAPS`, `SYS_RUNTIME_SELECT`, `PROP_VENDOR_RUNTIME_CAPS`, and `PROP_VENDOR_RUNTIME_SELECT`)
- **`wirespec.mcp`** (`wirespec-mcp` / `python -m wirespec.mcp`): Read-only stdio MCP server
  - `detect_format(path)`: Identify image container or binary format from leading headers
  - `inspect_image(path)`: Summarize MCUboot, ESP, GBL3, Intel HEX, ELF, or MCUmgr ZIP metadata
  - `validate_memory_map(path, profile)`: Validate address extents, CCFG/app windows, or headers against public chip profiles
  - `sbl_frame_encode(cmd, payload_hex)`: Encode opcode-agnostic SBL command frames
  - `sbl_frame_decode(frame_hex)`: Decode and checksum-verify SBL frames

## Development

```bash
uv sync --group dev
uv run ruff check src tests
uv run mypy --strict src tests
uv run pytest -q
```


## Read-only MCP server

`wirespec-mcp` (or `python -m wirespec.mcp`) serves JSON-RPC 2.0 over stdio and refuses all file reads unless directory roots are explicitly allowed:

```bash
wirespec-mcp --allow-root /path/to/firmware
# or via environment variable (path-separated)
WIRESPEC_ALLOWED_ROOTS=/path/to/firmware wirespec-mcp
```


## License

Copyright (c) 2026 SMLIGHT. Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
