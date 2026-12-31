# Changelog

All notable changes to pico-se050. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version
numbers follow [Semantic Versioning](https://semver.org/) as described in
[RELEASING.md](RELEASING.md).

## [Unreleased]

### Added

- **Unverified, not run on a part:** sessions opened with a UserID (a
  PIN), for keys whose policy names a user. `se050_userid_create`
  writes a UserID, `se050_session_open` opens a session with it
  (CreateSession, then VerifySessionUserID), `se050_session_close`
  closes it and `se050_session_forget` drops it without sending
  (`src/se050_unverified.h`, built only with `SE050_UNVERIFIED`). While
  a session is attached every command goes in it, wrapped in
  ProcessSessionCmd, inside the Platform SCP03 channel if there is one.
  A policy rule that names the UserID then holds for the session, so a
  key pair can be made that agrees on a key only after the PIN is shown.
  Nothing the library sends can leave an object that cannot be deleted:
  a UserID is always written with the policy "all other users may
  delete" (without a policy set nobody could delete it), a maximum of
  attempts is never sent, and no session is opened with the applet's own
  authentication objects. **The price, for now: someone who can talk to
  the chip can delete the UserID and write their own**, so this keeps
  out a mistake and not an attacker on the bus; and the value crosses
  the bus in the clear unless a Platform SCP03 channel is attached.
  `docs/se050.md`, "Sessions", has the bytes, the sources and what is to
  be checked. `examples/pico_verify` built with `-DVERIFY_SESSION=ON`
  runs it on a part and deletes what it made (image
  `pico_se050_verify_session`), and `-DVERIFY_CLEANUP=ON` now deletes
  the example's UserID too (image `pico_se050_verify_cleanup`, new among
  the release's files).

### Changed

- `docs/status.md`, `docs/se050.md`: `se050_p256_generate_with_policy`
  and the key commands have run on an SE050E2 from the default build of
  0.5.0, with the same answers as before
  ([#36](https://github.com/hlan-net/pico-se050/issues/36)). The policy
  command had not run from there when 0.5.0 was released.
- `struct se050_t1` has one more member, `session`, which the default
  build never sets. `se050_scp03_open` is refused while it is set: the
  channel is opened before a session.
- `make test-verify` runs the example twice again: from the default
  library, and with `SE050_UNVERIFIED` for the session run.

## [0.5.0] - 2026-12-29

The commands that joined unverified in 0.4.0 have run on a part and are
in the default build, and with them a new one: generating a key pair with
a policy set, which has run on a part with one set. **The default build
now holds commands that change the chip** (`src/se050_p256.h`):
generating a key pair, with or without a policy set, and deleting an
object. The public interface is larger by the eleven functions and the
policies below. Nothing calls them unless the application does.

### Added

- To `src/se050_apdu.h`, which still only reads: `se050_read_object`,
  `se050_read_unique_id`, `se050_read_type`, `se050_read_size` and
  `se050_get_timestamp`.
- `src/se050_p256.h`, an EC key pair on NIST P-256:
  `se050_p256_generate`, `se050_p256_public_key`, `se050_p256_sign`,
  `se050_p256_verify`, `se050_p256_ecdh` and `se050_delete_object`.
  **Generate and delete change the chip.** An application that compiles
  the library's files itself adds `src/se050_p256.c` if it uses them.
- `test/check_default.sh`: fails if the default build holds a command
  that `src/se050_unverified.h` declares or `docs/status.md` has as
  unverified; with `--unverified`, if a build with `SE050_UNVERIFIED`
  lacks one that the header declares.
- Policies, the rules for an object's use, and
  `se050_p256_generate_with_policy`, which has the chip generate an EC
  key pair on NIST P-256 with a policy set (`src/se050_p256.h`,
  `SE050_ALLOW_*`, `se050_policy_encode`,
  `se050_cmd_p256_generate_policy`). **It changes the chip**, and is in
  the default build. A policy set is given when the object is created
  and stays with it for good. It is written from NXP's AN12413 for the
  SE050, not the SE050E. The command is **verified** on an SE050E2 (applet 7.2.0, OM-SE050ARD-E board) with one
  set, key agreement, read and delete for all other users
  ([#29](https://github.com/hlan-net/pico-se050/issues/29)); no other
  rule or set has run on a part. It ran when it was still built only with
  `SE050_UNVERIFIED`; it then moved into the default build with no change
  of logic, and has not run on a part from there yet.
  The library sends only a set that leaves the object deletable by
  anyone, and never `REQUIRE_SM`, `REQUIRE_PCR_VALUE` or `FORBID_ALL`:
  what could not be undone on the part waits for a run on one.
  `examples/pico_verify` built with `-DVERIFY_POLICY=ON` generates such
  a pair, tries what the set allows and what it does not, and deletes
  it; the image is `pico_se050_verify_policy`. `docs/se050.md`,
  "Policies", has the bytes, what the chip answered and what is still
  open, and "A key that guards other keys" how a pair made in the chip
  keeps secrets stored outside it. The chip does not generate AES keys,
  so there is no command for them.

### Changed

- These eleven are **verified** on an SE050E2 (applet 7.2.0,
  OM-SE050ARD-E board), as they were in 0.4.0
  ([#23](https://github.com/hlan-net/pico-se050/issues/23)).
  `docs/se050.md`, "More reads, and the P-256 key commands", has what the
  chip answered and what is still open. The move changed no logic.
- `src/se050_unverified.h` declares no command now and includes the two
  headers above, so code written for 0.4.0 with `SE050_UNVERIFIED` still
  builds. The switch stays for the next unverified command.
- `examples/pico_verify` is built from the default library, without
  `PICO_SE050_UNVERIFIED`, in every variant.

### Known limitations

- Run on one part only: an SE050E2 (applet 7.2.0) on an OM-SE050ARD-E
  board, with an RP2350 (Adafruit Feather RP2350), I2C at 100 kHz, in
  the clear. The eleven commands of 0.4.0 ran there before and after they
  moved into the default build
  ([#23](https://github.com/hlan-net/pico-se050/issues/23),
  [#27](https://github.com/hlan-net/pico-se050/issues/27) to
  [#29](https://github.com/hlan-net/pico-se050/issues/29)).
- `se050_p256_generate_with_policy` **has not run on a part from the
  default build.** It ran once, with one policy set, when it was built
  only with `SE050_UNVERIFIED`; the move changed no logic. Versions
  before 1.0.0 may be released this way; the run is owed before 1.0.0
  (`ROADMAP.md`).
- Only that one policy set has run on a part. Another rule or set, more
  of what a set does not allow, a policy for an identifier in use, a
  rule for a named user, and the command through a Platform SCP03
  channel are tested against the model only
  ([#33](https://github.com/hlan-net/pico-se050/issues/33)). The model
  is written from the same sources as the code, so a part may answer
  differently.
- A policy set must leave the object deletable by anyone, so anyone on
  the bus can delete a key made with one. They cannot use or read it
  beyond what its rules say. A rule for a named user has no use until
  the library opens sessions (planned for 0.6.0).
- None of the new commands has run through a Platform SCP03 channel on
  a part, and `port/linux` has still not run on one.
- The other limitations of 0.4.0 stand: published default keys, error
  status words not authenticated in the channel, what is and is not
  zeroed, `budget_ms`, and `se050_t1_transceive` sending whatever
  command it is given in the clear.

## [0.4.0] - 2026-12-27

The interface is tidied, and the first unverified commands join: more
reads, and an EC key pair on NIST P-256. An application of 0.3.0 needs
the four changes marked **Breaking**.

Nothing new in this version has run on a part yet. The default build
holds only the tidied interface; the new commands are unverified and
out of it (`docs/status.md`).

### Changed

- **Breaking.** The answer buffer is the caller's. Call
  `se050_set_buffer(&t, buf, sizeof(buf))` after `se050_t1_init` and
  before the first command or `se050_scp03_open`; `SE050_BUFFER_SIZE`
  bytes take every answer, and a smaller buffer is allowed. A command
  without a buffer is `SE050_T1_ERR_ARG` and sends nothing. The static
  buffer inside `se050_apdu.c` is gone, and with it the library's last
  state outside `struct se050_t1`.
- **Breaking.** `se050_last_answer` takes the transport:
  `se050_last_answer(&t, &len)`. It has an answer only after
  `SE050_ERR_FORMAT`, until the next command or `se050_forget_answer`.
- **Breaking.** `se050_t1_transceive` and `se050_t1_transceive_once` are
  refused with `SE050_T1_ERR_ARG`, nothing sent, while a Platform SCP03
  channel is attached (from `se050_scp03_open` until `se050_scp03_close`):
  they would send in the clear around the channel.
- Every command zeroes the answer buffer before it returns, and every
  call of the transport its block buffers (`rx`, `last`): random bytes
  and other answers no longer stay behind in the driver.
- With a clock on the bus, `budget_ms` and the block waiting time are
  counted by it, bus transfers included: a call returns at most the
  transfers of one block after its deadline. `idle` is then called by the
  clock as well. Without a clock the count is as before, in the delays
  between polls alone.

### Added

- **Unverified** commands, the first under the two levels of
  `CONTRIBUTING.md`: `se050_read_object` (a whole object),
  `se050_read_unique_id`, `se050_read_type`, `se050_read_size` and
  `se050_get_timestamp`, in `src/se050_unverified.h`. All only read.
  They are tested against the model and **have not run on a part**; they
  are built only with `SE050_UNVERIFIED` (CMake
  `PICO_SE050_UNVERIFIED=ON`, default OFF), and the default build is as
  before. `docs/status.md` lists them, and `docs/se050.md`, "Unverified
  commands", what to look for on a part.
- **Unverified** key commands for an EC key pair on NIST P-256, in the
  same header and behind the same switch: `se050_p256_generate` (the
  chip makes the pair; the private key stays on it),
  `se050_p256_public_key`, `se050_p256_sign` and `se050_p256_verify`
  (ECDSA over a SHA-256 digest the caller computed), `se050_p256_ecdh`
  and `se050_delete_object`. **They change the chip and have not run on
  a part.** Each is put on the bus at most once
  (`SE050_T1_ERR_UNKNOWN` when its fate is not known); generate and
  delete take only identifiers from `00000001` to `7BFFFFFF` and send
  nothing for the applet's or NXP's objects. The model's signatures and
  secrets are made up, so the tests check bytes and rules, not
  cryptography.
- `examples/pico_verify`: runs the unverified commands on a part and
  prints a report for the "Ran on a part" issue form. It only reads by
  default; built with `-DVERIFY_KEYS=ON` it generates a key pair as
  object `7B5E0500`, uses it and deletes it again, touching nothing if
  that object exists. The release's files include both images
  (`pico_se050_verify`, `pico_se050_verify_keys`). Its run is tested
  against the model (`make test-verify`).
- `now_ms` in `struct i2c_bus`: an optional millisecond clock. A bus
  filled field by field with the rest zeroed needs no change. `port/pico`
  sets it (time since boot), and `port/linux` (CLOCK_MONOTONIC).
- `took_ms` in `struct se050_t1_stats`: the time a call took by that
  clock.
- `se050_forget_answer`, and `SE050_BUFFER_SIZE`.
- `src/se050_t1_internal.h` (not for applications): `se050_t1_exchange`,
  the transport's entry for the library's own files, which must send
  while a channel is attached.

### Removed

- **Breaking.** `se050_t1_transceive_at_most_once`: it was the same call
  as `se050_t1_transceive_once` since 0.3.0. Use that.

### Known limitations

- Nothing new in this version has run on a part: the changes to the
  interface, which are in the default build, and the unverified
  commands and `examples/pico_verify`, which are not, are tested
  against the model only; neither has the clock of `port/linux` run.
  The model is written from the same sources as the code, so a part may
  answer differently. Versions before 1.0.0 may be released this way;
  the runs are owed before 1.0.0 (`ROADMAP.md`).
- The answer is zeroed in the library's buffers, not in the application's
  own copy, on the stack of the Platform SCP03 opening (the answers to
  SELECT and INITIALIZE UPDATE, which are not secret), or in whatever the
  bus implementation keeps. After `SE050_ERR_FORMAT` the answer stays in
  the answer buffer until the next command or `se050_forget_answer`.
- Without a clock on the bus (`now_ms` NULL), `budget_ms` still counts
  only the waits between polls, and a call can take longer than its
  budget by the time of its transfers. With one, a transfer that is
  under way at the deadline is not cut short: the bus implementation
  bounds it.
- In the clear, `se050_t1_transceive` and `se050_t1_transceive_once`
  still send whatever command they are given. The library does not stop
  an application from sending one that changes the chip.
- The other limitations of 0.3.0 stand: published default keys, error
  status words not authenticated in the channel, no verified key
  commands, one part.

## [0.3.0] - 2026-12-24

A command is never sent twice by `_once`, and the channel opens only on
a part that reports what was seen. A second bus, for Linux.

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

[Unreleased]: https://github.com/hlan-net/pico-se050/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/hlan-net/pico-se050/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/hlan-net/pico-se050/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hlan-net/pico-se050/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hlan-net/pico-se050/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hlan-net/pico-se050/releases/tag/v0.1.0
