# Changelog

All notable changes to pico-se050. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
numbers follow [Semantic Versioning](https://semver.org/) as described in
[RELEASING.md](RELEASING.md).

## [Unreleased]

### Added

- `port/linux`: the bus over Linux's i2c-dev (`/dev/i2c-N`), for a
  Raspberry Pi or any other board Linux runs on; CMake target
  `pico_se050_i2c_linux`. Nothing in `src/` changed for it.
- `examples/linux_info`: `se050_info`, which runs the eight read-only
  commands once on a Linux I2C bus and prints the answers (`-t`: every
  block). `make linux` builds it.
- `make test-linux`: the port and `se050_info` against the model, with
  their ioctl calls redirected to it (`test/fake_i2cdev.h`).

### Known limitations

- `port/linux` and `se050_info` are tested against the model only; they
  have not been run on a part.

## [0.3.0] - 2026-12-24

A command is never sent twice by `_once`, and the channel opens only on
a part that reports what was seen.

### Changed

- `se050_t1_transceive_once` puts the command on the bus at most once:
  when the chip asks for the command again with an R-block that names it,
  the call now fails with `SE050_T1_ERR_UNKNOWN` (cause
  `SE050_T1_ERR_CRC`) instead of sending it again. It is now the same as
  `se050_t1_transceive_at_most_once`, which stays for callers of 0.2.0.
  The header says which call a command that must not run twice uses
  ([#11](https://github.com/hlan-net/pico-se050/issues/11)).

- `se050_scp03_open` fails with `SE050_ERR_FORMAT`, before EXTERNAL
  AUTHENTICATE, when the i parameter of the key information is not 00h
  (`SE050_SCP03_I_SEEN`), the one value seen on a part. The byte stays in
  `key_info` for a report; the "Ran on a part" issue form asks for it
  ([#12](https://github.com/hlan-net/pico-se050/issues/12)).

- Two levels for what reaches the chip, verified (run on a part) and
  unverified (tested against the model only). A new command may now join
  the library unverified: declared in `src/se050_unverified.h` and
  compiled only with `SE050_UNVERIFIED` (CMake `PICO_SE050_UNVERIFIED`,
  default OFF). `docs/status.md` lists the level of every function;
  `CONTRIBUTING.md` has the rules. No command is unverified yet, and
  the default build is unchanged. DeleteObject is no longer ruled out
  for an object the caller names; DeleteAll still is.

### Added

- `trace_fail` in `struct se050_t1`: called with every write attempt the
  bus reports as failed, the block and the bus's result. Such an attempt
  may have reached the chip, so a trace of a call that ends in
  `SE050_T1_ERR_UNKNOWN` (cause `SE050_T1_ERR_BUS`) now holds the
  command. `trace` is unchanged; `examples/pico_scp03` sets both
  ([#10](https://github.com/hlan-net/pico-se050/issues/10)).
- `se050_exchange_once` (`src/se050_apdu_internal.h`, not for
  applications): the at-most-once path, in the clear and through a
  Platform SCP03 channel, for the first command that changes the chip
  ([#11](https://github.com/hlan-net/pico-se050/issues/11)).

### Known limitations

- The changes of this version are tested against the model. The path a
  part takes through them is the one of 0.2.0 (i parameter 00h, no block
  asked for again), and they have not been run on a part again.
- The SCP03 keys of `examples/pico_scp03` are the defaults NXP publishes
  for the SE050E: a channel opened with them protects nothing. Changing a
  chip's keys to your own (PUT KEY) is not in the library yet. Without
  the channel the I2C bus must be trusted.
- In the channel only answers with status word 9000 are authenticated;
  an error status word comes in the clear and may have been put there by
  someone on the bus.
- What the chip does with a command whose MAC does not verify, and
  whether it counts failed authentications, has not been tried on a part.
- No commands that create, use or delete keys, and no commands longer
  than one block (254 bytes). See [ROADMAP.md](ROADMAP.md).
- The commands of `se050_apdu.h` only read, but `se050_t1_transceive`,
  `_once` and `_at_most_once` are public and send whatever command they
  are given. The library does not stop an application from sending one
  that changes the chip.
- The last answer stays in the driver's receive buffers after a call; it
  is not zeroed.
- `budget_ms` counts the waits between polls, not the time the bus
  transfers themselves take, so a call can take longer than its budget.
- Run on an SE050E2 (OM-SE050ARD-E) only; SCP03 once, with an RP2350.
  `docs/se050.md` lists what has been seen on a part and what has not.

## [0.2.0] - 2026-12-20

Platform SCP03.

### Added

- Platform SCP03 (`se050_scp03.h`): `se050_scp03_open` selects the applet
  and opens a channel encrypted and authenticated both ways (security
  level 33h); the commands of `se050_apdu.h` then go through it. After
  any failure in the channel no command is sent, in the clear or not,
  until it is opened again. Run once on an SE050E2. Answers with a status
  word other than 9000 are not authenticated (see `se050_scp03.h`).
- `PICO_SE050_SCP03` (CMake, default ON) and `SE050_NO_SCP03`: build
  without the channel.
- `se050_t1_transceive_at_most_once`: as `_once`, but a command is not
  sent again even when the chip asks for it.
- AES-128 and AES-CMAC (`se050_aes.h`) for SCP03, without a lookup that
  depends on a secret.
- `examples/pico_scp03`: opens the channel with the SE050E's published
  default keys and reads through it, once per power-up and not again
  after a failure; drives ENA if `ENA_PIN` is set.
- The model of the chip knows SCP03, and checks that a command in the
  channel is, in the clear, one that may reach the chip.

### Changed

- `struct se050_t1` has a new field, `scp03`, and `se050_select` is
  refused while a channel is attached.
- New error codes `SE050_ERR_SCP03_AUTH`, `SE050_ERR_SCP03_MAC` and
  `SE050_ERR_SCP03_CLOSED`.
- The trace hook is called for a block written only once the chip has
  acknowledged it, no longer on the first attempt.

### Known limitations

- The SCP03 keys of `examples/pico_scp03` are the defaults NXP publishes
  for the SE050E: a channel opened with them protects nothing. Changing a
  chip's keys to your own (PUT KEY) is not in the library yet. Without
  the channel the I2C bus must be trusted.
- In the channel only answers with status word 9000 are authenticated;
  an error status word comes in the clear and may have been put there by
  someone on the bus.
- What the chip does with a command whose MAC does not verify, and
  whether it counts failed authentications, has not been tried on a part.
- No commands that create, use or delete keys, and no commands longer
  than one block (254 bytes). See [ROADMAP.md](ROADMAP.md).
- The commands of `se050_apdu.h` only read, but `se050_t1_transceive`,
  `_once` and `_at_most_once` are public and send whatever command they
  are given. The library does not stop an application from sending one
  that changes the chip.
- The last answer stays in the driver's receive buffers after a call; it
  is not zeroed.
- `budget_ms` counts the waits between polls, not the time the bus
  transfers themselves take, so a call can take longer than its budget.
- Run on an SE050E2 (OM-SE050ARD-E) only; SCP03 once, with an RP2350.
  `docs/se050.md` lists what has been seen on a part and what has not.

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

[Unreleased]: https://github.com/hlan-net/pico-se050/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/hlan-net/pico-se050/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hlan-net/pico-se050/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hlan-net/pico-se050/releases/tag/v0.1.0
