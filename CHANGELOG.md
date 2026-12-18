# Changelog

All notable changes to pico-se050. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
numbers follow [Semantic Versioning](https://semver.org/) as described in
[RELEASING.md](RELEASING.md).

## [Unreleased]

## [0.1.0] - 2026-12-18

The first release.

### Added

- T=1 over I2C (UM11225): framing, CRC, sequence numbers, chained answers,
  R-blocks, RESYNCH, GET ATR, soft reset, waiting time extensions, a
  bounded deadline per call (`budget_ms`), and telling a failure that
  leaves a command's fate unknown (`SE050_T1_ERR_UNKNOWN`) from one that
  does not.
- Read-only commands of the IoT applet 7.2: SELECT, GetVersion,
  GetRandom, ReadECCurveList, GetFreeMemory, ReadIDList,
  CheckObjectExists, ReadAttributes.
- `port/pico`: the I2C bus for the RP2040 and RP2350 with the Pico SDK.
- `examples/pico_info`: reads the applet version, free memory and random
  bytes and prints them on USB serial.
- A model of the chip (`test/fake_se050.c`) with switchable faults, and
  tests that check every command byte for byte against it, plainly and
  with AddressSanitizer and UBSan.
- A fuzzer for the transport and the parsing of answers (`fuzz/`).
- `src/se050_version.h`: the version as `PICO_SE050_VERSION_MAJOR`,
  `_MINOR`, `_PATCH` and `PICO_SE050_VERSION_STRING`.

### Known limitations

- No SCP03 and no authentication of the chip: the I2C bus must be
  trusted. Do not use GetRandom's output as key material.
- No commands that create, use or delete keys, and no commands longer
  than one block (254 bytes). See [ROADMAP.md](ROADMAP.md).
- The commands of `se050_apdu.h` only read, but `se050_t1_transceive`
  and `se050_t1_transceive_once` are public and send whatever command
  they are given. The library does not stop an application from sending
  one that changes the chip.
- The last answer stays in the driver's receive buffers after a call; it
  is not zeroed.
- `budget_ms` counts the waits between polls, not the time the bus
  transfers themselves take, so a call can take longer than its budget.
- Run on an SE050E2 (OM-SE050ARD-E) only. `docs/se050.md` lists what has
  been seen on a part and what has not.

[Unreleased]: https://github.com/hlan-net/pico-se050/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hlan-net/pico-se050/releases/tag/v0.1.0
