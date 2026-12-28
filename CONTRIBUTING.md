# Contributing to pico-se050

Thank you for helping. pico-se050 talks to a secure element, so it is
careful about two things above all: that every byte it sends has a source,
and that nobody sends a real chip a command that could change it
without knowing whether that command has been tried on a part. The rules below follow from that.

## Reporting a problem

Open an issue. Say which part and board you used (for example SE050E2 on
an OM-SE050ARD-E), the microcontroller and I2C speed, the call that failed,
the error it returned (`se050_strerror`), and, if you can, a trace of the
blocks (`t.trace`, and `t.trace_fail` for the writes that failed). For a security problem, do not open a public issue:
use GitHub's private vulnerability reporting on this repository
("Security" tab, "Report a vulnerability").

## Before you open a pull request

- Run `make test`. It builds the tests twice, plainly and with
  `-fsanitize=address,undefined`, and both must pass. The compiler flags
  include `-Werror`.
- If you changed the transport or the parsing of answers, run the fuzzer
  for a while too (see the top of `fuzz/fuzz_chip.c`).
- If you touched `port/pico`, check that the example still builds for
  `pico` and `pico2` (CI does this with Pico SDK 2.3.1).
- If you touched `port/linux` or `examples/linux_info`, run
  `make test-linux` (on Linux).
- Keep the pull request to one change, and say in it what was tested on
  the development machine and what on a part.

## Code

- C11, no heap, no vendor SDK and no RTOS in `src/`. The library reaches
  the hardware only through `i2c_bus.h`; anything specific to a
  microcontroller goes under `port/`.
- Every call stays bounded: no loop may wait without counting against
  `budget_ms`, and long waits call `idle`. Bus transfers and delays go
  through the helpers in `se050_t1.c` that read the bus's clock.
- No static state in `src/`, and nothing of an answer left behind: an
  answer goes to the caller's buffer and is zeroed before the call
  returns.
- Each file starts with `SPDX-License-Identifier: Apache-2.0`.
- Follow the style around you: two-space indentation, lines up to about
  120 characters, comments in plain full sentences.

## Facts and their sources

Each fact about the protocol or a command (a byte, a tag, a timing, a
rule) cites where it comes from: NXP's documents (such as UM11225), or a
public implementation read as a reference, with its commit. Write the
source next to the code, in the lettered lists at the top of
`se050_t1.c` and `se050_apdu.c`, and in `docs/se050.md`.

- Do not copy code from NXP's Plug & Trust middleware or any other
  implementation; read them for facts only, as `README.md` says.
- Say what has been seen on a part and what has not. Mark what is
  inferred or unverified as "TO BE CHECKED".
- Where sources disagree, write down both and which one the code follows,
  and why.

## Verified and unverified

A function that reaches the chip is at one of two levels, and
`docs/status.md` lists every one with its level:

- **Verified**: it has run on a real part, and `docs/se050.md` records
  what the chip answered.
- **Unverified**: it is written from the sources and tested against the
  model only.

A new command may join the library unverified, so that it does not wait
for someone with a part, and is worked through later. An unverified
command:

1. is declared in `src/se050_unverified.h`, not in `src/se050_apdu.h`
   or `src/se050_p256.h`, and is compiled only when `SE050_UNVERIFIED`
   is defined (CMake: `PICO_SE050_UNVERIFIED=ON`, default OFF). The default build holds
   verified commands only, and `test/check_default.sh` checks it;
2. has a row in `docs/status.md`, and says "unverified" in its comment
   and in the changelog entry that adds it;
3. meets every other rule here: a source for each byte, tests against
   the model, and, if it changes the chip, the rules of the next
   section.

It becomes verified by a pull request that records the run in
`docs/se050.md`, updates its row in `docs/status.md` (part, applet
version, date, the report's issue) and moves its declaration out of
`src/se050_unverified.h`. Verified means verified on the parts the row
names.

## Commands that change the chip

A command that creates, uses or deletes a key or object, opens a
session, or changes the chip in any other way:

1. is sent at most once, with `se050_exchange_once`
   (`src/se050_apdu_internal.h`), which goes through the Platform SCP03
   channel when one is attached and sends as `se050_t1_transceive_once`
   does in either case, and the caller handles
   `SE050_T1_ERR_UNKNOWN` by reading the chip's state before anything else;
2. is known to the model (`test/fake_se050.c`), and the list of blocks
   that may reach a real part (`test/fake_se050.h`) is extended byte by
   byte, written again rather than taken from `se050_apdu.c`;
3. can be undone on the same part: what it creates can be deleted, what
   it sets can be set back. A command that cannot be undone (changing
   the Platform SCP03 keys with PUT KEY, locking, a policy that forbids
   deletion, anything that uses up a counter of the chip for good) does
   not join the library even as unverified until it has run on a part.
   So a command that takes a policy set takes only one that leaves the
   object deletable by anyone (`se050_policy_encode`,
   `src/se050_unverified.h`), and the model's list holds the same rule.

DeleteAll (`80 04 00 2A`) is never sent. DeleteObject (`80 04 00 28`) is
sent only for one identifier the caller names, and never for an
identifier in the ranges NXP reserves (`7FFFxxxx` and `F0xxxxxx`).
See [ROADMAP.md](ROADMAP.md) for what is planned.

## Tests

Every change to the transport or the commands comes with tests in
`test/test_se050.c` against the model, with the faults it needs switched
on. A test must not lower the checks on what reaches the chip: the
`forbidden` count stays 0. Remember that the model is written from the
same sources as the code, so a passing test shows that the code does what
it intends, not that the chip agrees.

## Licence

By contributing you agree that your contribution is licensed under the
Apache License 2.0, as the rest of the project (see `LICENSE` and
`NOTICE`).
